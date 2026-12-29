#!/usr/bin/env python3
"""Verify the funded EVM daemon against a separate private BIP8 Signet validator."""
import argparse
from contextlib import contextmanager
from pathlib import Path
import secrets
import socket
import subprocess
import time
from urllib.parse import urlsplit

from rehearse_bip8 import require
from rehearse_evm import check_native, program, register
from rehearse_lip007 import MINIMUM, WINDOW
from rehearse_peg import DEPOSIT_FEE, RESERVATION, WALLET, address, initialize, mine, registration, running, save
from test_framework.authproxy import JSONRPCException
from test_framework.messages import hash256
from test_framework.util import PortSeed, assert_raises_rpc_error, get_rpc_proxy, rpc_url

# The daemon exercises the updated V3 draft. Keep its expected economics
# independent of the older standalone rehearsal executable's fixtures.
PRIVATE_GENESIS = "5557c281d5f0f394bd38c9c4c6bd641d2920ffae34a3c7713da43eb2ce80a4aa"
ATOMS = 10**18
PREMINE = 3_750_000_000 * ATOMS
INTERVAL = 3_000_000
REWARDS = (2_500 * ATOMS, 1_250 * ATOMS, 625 * ATOMS, 625 * ATOMS // 2)
ALLOCATION = "0x2e852519888fe0722510a2afc60c0630ca6a78ed"
FOUNDATION = "0x99b7484ff492e6afa36621030efec61f0fe12ee6"
FEE_MINER = "0x" + "12" * 20
OTHER = "0x" + "34" * 20
CODE = "0x60005460005260206000f3"


def daemon_args(opts, out, parent, clock, name="evm"):
    data = out / name
    data.mkdir(exist_ok=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        evm_port = s.getsockname()[1]
    args = [opts.evm_binary, f"-datadir={data}", "-signet", "-signetchallenge=012e",
            "-networkactive=0", "-listen=0", "-connect=0", "-dnsseed=0", "-listenonion=0",
            "-discover=0", "-disablewallet=1", "-litedrivesidechain=0", "-litedriveevm=1",
            "-litedriveevmlitecoinauxpow=1", "-litedriveevmperpetual=1", "-litedriverole=miner",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={evm_port}",
            f"-mocktime={clock}", "-printtoconsole=0"]
    if parent is None:
        args.append("-bip8standalone=1")
    else:
        port = urlsplit(parent.rpc_url).port
        args += [f"-bip8parentdir={out / 'node' / 'signet'}", f"-bip8parentport={port}",
                 f"-bip8runtime={opts.runtime.resolve()}"]
    return data, evm_port, args


def refuse(opts, out, clock, expected, *options):
    _, _, args = daemon_args(opts, out, None, clock)
    result = subprocess.run([*args, *options], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=30)
    require(result.returncode > 0 and expected in result.stdout,
            f"Expected {expected!r} for {options}: {result.stdout[-1200:]}")


@contextmanager
def daemon(opts, out, parent, clock, name):
    data, evm_port, args = daemon_args(opts, out, parent, clock, name)
    with (out / f"{name}.log").open("a") as log:
        proc = subprocess.Popen(args, stdout=log, stderr=log)
        evm = None
        try:
            deadline = time.monotonic() + 120
            while True:
                require(proc.poll() is None, f"Private daemon startup failed, see {name}.log")
                try:
                    url = rpc_url(str(data), 1, "signet", f"127.0.0.1:{evm_port}")
                    candidate = get_rpc_proxy(url, 1, timeout=150)
                    net = candidate.getnetworkinfo()
                    evm = candidate
                    break
                except (ValueError, OSError, JSONRPCException) as exc:
                    if isinstance(exc, JSONRPCException) and exc.error["code"] != -28:
                        raise
                    require(time.monotonic() < deadline, "Private EVM startup timeout")
                    time.sleep(0.1)
            require(not net["networkactive"] and not net["connections"], "EVM network enabled")
            yield evm
        finally:
            if proc.poll() is None:
                if evm:
                    evm.stop()
                else:
                    proc.terminate()
                proc.wait(timeout=90)
            if evm:
                require(proc.returncode == 0, "Private EVM daemon failed to stop")


class MiningPair:
    """Two isolated EVM databases. Relay raw transactions and shares through RPC, without P2P."""

    def __init__(self, miner, verifier):
        self.miner = miner
        self.verifier = verifier

    def __getattr__(self, method):
        primary = getattr(self.miner, method)
        # Only the miner owns the signing account and solves the share. Both
        # daemons build their own templates and execute the same signed data.
        if method in ("litedriveevm_newaccount", "litedriveevm_signtransaction", "litedriveevm_privateproof"):
            return primary

        def compare(*args):
            a = primary(*args)
            b = getattr(self.verifier, method)(*args)
            if method == "litedriveevm_getInfo":
                # Process-local telemetry can differ.
                keys = ("network_id", "height", "tip", "state_root", "drivechain", "private_parent_attached")
                require(all(a[k] == b[k] for k in keys), "EVM nodes disagree on chain or activation state")
            else:
                require(a == b, f"EVM nodes disagree on {method}")
            return a
        return compare


@contextmanager
def pair(opts, out, parent, clock):
    with daemon(opts, out, parent, clock, "evm") as miner, daemon(opts, out, parent, clock, "verifier") as verifier:
        yield MiningPair(miner, verifier)


def balance(evm, owner, height="latest"):
    return int(evm.eth_getBalance(owner, height), 16)


def subsidy(height):
    return REWARDS[min((height - 1) // INTERVAL, len(REWARDS) - 1)] if height else 0


def issued(height):
    total = PREMINE
    for reward in REWARDS[:-1]:
        paid = min(height, INTERVAL)
        total += paid * reward
        height -= paid
    return total + height * REWARDS[-1]


def verify(rpc, evm):
    status = evm.litedriveevm_getInfo()
    state = evm.litedriveevm_privateinfo()
    height = status["height"]
    require(status["profile"] == "private-signet-standalone-v3" and
            status["private_parent_attached"] is (rpc is not None), "Wrong private EVM mode")
    if rpc is None:
        require(state["parent"] == PRIVATE_GENESIS and state["parent_height"] == 0,
                "Standalone work must use the private genesis anchor")
    else:
        require(state["parent"] == rpc.getbestblockhash() and state["parent_height"] == rpc.getblockcount(),
                "EVM followed the wrong parent")
    require(status["sidechain_id"] == 2015 and status["evm_chain_id"] == 51385 and
            status["native_currency_decimals"] == 18 and status["premine_recipient"].lower() == ALLOCATION and
            status["premine_drive"] * ATOMS == PREMINE and balance(evm, ALLOCATION, "0x0") == PREMINE and
            balance(evm, ALLOCATION) == PREMINE, "Wrong V3 identity or genesis allocation")
    require(status["perpetual_subsidy"] and status["block_subsidy_height"] == height + 1 and
            status["halving_interval_blocks"] == INTERVAL and status["subsidy_halvings"] == 3 and
            status["block_subsidy_drive"] * ATOMS == int(status["block_subsidy_drive_atoms"]) == subsidy(height + 1)
            and int(state["issued"], 16) == issued(height), "Wrong DRIVE subsidy or gross issuance")
    require(status["producer_reward_maturity_blocks"] == 100 and status["miner_fee_share_bps"] == 10000 and
            status["foundation_subsidy_share_bps"] == 0 and status["foundation_evm_address"] == "" and
            balance(evm, FOUNDATION) == 0 and state["immature"] == min(100, height),
            "DRIVE maturity or miner accounting changed")
    # Heights 2..100 pay OTHER. The first miner spent their matured block
    # reward at 101, and the later fee miner's subsidy remains immature.
    if 101 <= height <= 200:
        require(balance(evm, OTHER) == issued(height - 100) - issued(1), "Wrong matured miner balance")
    return status, state


def produce(rpc, evm, reward, report, *, replace=None):
    if replace is None:
        report["evm_clock"] = evm.litedriveevm_privatetick()
    job = evm.litedriveevm_createauxblock(reward)
    if replace is not None:
        require(job["height"] == replace["height"] and job["previousblockhash"] == replace["previousblockhash"]
                and job["hash"] != replace["hash"]
                and job["litecoinpreviousblockhash"] != replace["litecoinpreviousblockhash"],
                "The Litecoin decision did not refresh work at the same EVM height")
    anchor = PRIVATE_GENESIS if rpc is None else rpc.getbestblockhash()
    require(job["chainid"] == 2015 and job["litecoinpreviousblockhash"] == anchor,
            "EVM job did not bind the expected Signet anchor")
    share = evm.litedriveevm_privateproof(job)
    result = evm.litedriveevm_submitauxblock(job["hash"], share)
    require(result["selected"] and result["blockhash"] == evm.litedriveevm_getInfo()["tip"],
            "EVM block was not selected")
    return result["blockhash"]


def options():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("bindir", "source", "output", "evm-binary", "runtime"):
        parser.add_argument("--" + flag, required=True, type=Path)
    return parser.parse_args()


def send(evm, owner, password, nonce, data, to=None):
    tx = {"type": "0x2", "from": owner, "nonce": hex(nonce), "gas": "0x493e0",
          "maxFeePerGas": hex(2 * 10**9), "maxPriorityFeePerGas": hex(10**9), "data": data}
    if to:
        tx["to"] = to
    signed = evm.litedriveevm_signtransaction(owner, password, tx)
    txid = evm.eth_sendRawTransaction(signed["raw"])
    require(txid == signed["hash"], "Transaction id mismatch")
    return txid


def pay_fee(rpc, evm, report, owner, txid, *, replace=None):
    before = balance(evm, FEE_MINER)
    block = produce(rpc, evm, FEE_MINER, report, replace=replace)
    receipt = evm.eth_getTransactionReceipt(txid)
    require(receipt and receipt["status"] == "0x1" and receipt["blockHash"] == "0x" + block, receipt)
    fee = int(receipt["gasUsed"], 16) * int(receipt["effectiveGasPrice"], 16)
    mined = evm.eth_getBlockByNumber(receipt["blockNumber"], False)
    require(mined["miner"].lower() == FEE_MINER and mined["hash"] == receipt["blockHash"] and
            fee > 0 and balance(evm, FEE_MINER) == before + fee and
            balance(evm, owner) == subsidy(1) - before - fee, "Wrong fee allocation or subsidy")
    return receipt, fee


def history(evm, report):
    contract = report["deployment"]["contractAddress"]
    if "standalone_tip" in report:
        prior = evm.eth_getBlockByNumber("0x65", False)
        require(prior["hash"] == "0x" + report["standalone_tip"] and
                prior["stateRoot"] == "0x" + report["standalone_root"], "Pre-registration block changed")
    require(evm.eth_getBlockByNumber("0x1", False)["hash"] == "0x" + report["first"] and
            evm.eth_getTransactionReceipt(report["deployment"]["transactionHash"]) == report["deployment"] and
            evm.eth_getCode(contract, "latest") == CODE and
            int(evm.eth_getStorageAt(contract, "0x0", "latest"), 16) == 42 and
            balance(evm, report["owner"], "0x65") == subsidy(1) - report["deployment_fee_atoms"],
            "Earlier contract, storage, balance or receipt changed")
    if "transition" in report:
        require(evm.eth_getTransactionReceipt(report["transition"]["transactionHash"]) == report["transition"],
                "Activation transaction receipt changed")


def build_history(rpc, evm, report):
    password = secrets.token_urlsafe(32)
    owner = report["owner"] = evm.litedriveevm_newaccount(password)["address"]
    report["first"] = produce(rpc, evm, owner, report)
    for height in range(2, 101):
        produce(rpc, evm, OTHER, report)
        if height % 20 == 0:
            print("EVM height", height, flush=True)
            verify(rpc, evm)
    require(balance(evm, owner) == balance(evm, FEE_MINER) == 0, "Immature rewards spendable")
    txid = send(evm, owner, password, 0, "0x602a600055600b6011600039600b6000f3" + CODE[2:])
    report["deployment"], report["deployment_fee_atoms"] = pay_fee(rpc, evm, report, owner, txid)
    history(evm, report)
    print("Deployed test contract with matured subsidy, fee", report["deployment_fee_atoms"], flush=True)
    return password


def phase(rpc, evm, report, reason):
    status, state = verify(rpc, evm)
    peg = status["drivechain"]
    active = reason == "verified-test-registration"
    reg = None if reason == "awaiting-verified-registration" else report["evm"]["registration"]
    require(peg["reason"] == reason and peg["enabled"] == active and peg["registration"] == reg and
            not peg["deposits_enabled"] and not peg["withdrawals_enabled"], peg)
    require(("treasury" in state) == active, "Vault installed in the wrong phase")
    return status, state


def standalone(rpc, evm, report):
    initial, state = phase(rpc, evm, report, "awaiting-verified-registration")
    require(initial["height"] == 0 and bytes.fromhex(initial["tip"])[::-1].hex() == state["genesis"] and
            hash256(b"LIP5/rules" + bytes.fromhex(state["manifest"])).hex() == state["rules"],
            "EVM profile differs from the daemon genesis or proposal rules")
    report["profile"] = {k: state[k] for k in ("rules", "genesis", "manifest", "token")}
    password = build_history(rpc, evm, report)
    status, _ = phase(rpc, evm, report, "awaiting-verified-registration")
    require(status["height"] == 101, "Unexpected standalone height")
    report["standalone_tip"] = status["tip"]
    report["standalone_root"] = status["state_root"]
    return password


def activate(opts, rpc, evm, out, report, password):
    token = "0x" + report["profile"]["token"]
    owner = report["owner"]
    runtime = "0x" + opts.runtime.read_text().strip()
    blocks = report["vote_blocks"] = []
    checkpoints = set(range(0, WINDOW, WINDOW // 16)) | {1, MINIMUM - 1, MINIMUM, WINDOW - 1}
    status, _ = phase(rpc, evm, report, "awaiting-verified-registration")
    require(status["tip"] == report["standalone_tip"] and status["state_root"] == report["standalone_root"]
            and evm.eth_getCode(token, "latest") == "0x", "Parent attachment changed standalone history")
    history(evm, report)
    report["standalone_restart_verified"] = True
    print("Verified standalone restart before registration", status["tip"], flush=True)

    def record(offset, expected_hash, reason):
        status, state = phase(rpc, evm, report, reason)
        height = status["height"]
        block = evm.eth_getBlockByNumber(hex(height), False)
        previous = blocks[-1]["hash"] if blocks else report["standalone_tip"]
        require(height == 102 + len(blocks) and state["parent_height"] == report["registration_proposal"]["height"] + offset
                and block["parentHash"] == "0x" + previous and block["hash"] == "0x" + expected_hash
                and status["tip"] == expected_hash and block["stateRoot"] == "0x" + status["state_root"],
                f"Discontinuous EVM work at registration offset {offset}")
        active = offset >= WINDOW
        require(evm.eth_getCode(token, hex(height)) == (runtime if active else "0x"),
                "Vault code changed on the wrong block")
        if active:
            require(state["treasury"] == 0 and state["reference"] == state["parent_height"],
                    "Vault failed to track the current parent")
        fees = report["deployment_fee_atoms"] + report.get("transition_fee_atoms", 0)
        require(balance(evm, FEE_MINER) == fees and balance(evm, owner) == subsidy(1) - fees,
                "DRIVE balances changed across the vote")
        history(evm, report)
        blocks.append({"offset": offset, "height": height, "hash": expected_hash,
                       "parent": state["parent"], "root": status["state_root"], "active": active})
        print("Vote offset", offset, "EVM height", height, reason, flush=True)

    old_work = old_share = None

    def on_vote(offset):
        nonlocal old_work, old_share
        if offset not in checkpoints:
            return
        record(offset, produce(rpc, evm, OTHER, report), "awaiting-verified-registration")
        if offset == WINDOW - 1:
            # A signed contract call already in both mempools must survive
            # the validator's registration decision and pay the same miner.
            report["transition_txid"] = send(evm, owner, password, 1, "0x01", report["deployment"]["contractAddress"])
            # Keep a solved pool job in flight over the decision. Refresh
            # work at the same EVM height and clock before it is delivered.
            report["evm_clock"] = evm.litedriveevm_privatetick()
            old_work = evm.litedriveevm_createauxblock(FEE_MINER)
            require(old_work["litecoinpreviousblockhash"] == rpc.getbestblockhash(), "Unexpected pre-vote anchor")
            old_share = evm.litedriveevm_privateproof(old_work)

    register(rpc, out, report, on_vote=on_vote)
    require([b["offset"] for b in blocks] == sorted(checkpoints), "Missing EVM work during registration")
    prior = blocks[-1]
    status, _ = phase(rpc, evm, report, "awaiting-evm-anchor")
    require(status["tip"] == prior["hash"] and status["state_root"] == prior["root"] and
            evm.eth_getCode(token, "latest") == "0x", "Unanchored vault")
    require(old_work and old_share, "No pool work pending over the decision")
    report["transition"], report["transition_fee_atoms"] = pay_fee(
        rpc, evm, report, owner, report["transition_txid"], replace=old_work)
    for node in (evm.miner, evm.verifier):
        assert_raises_rpc_error(-26, "stale EVM job", node.litedriveevm_submitauxblock, old_work["hash"], old_share)
        info = node.getlitedrivechaininfo()
        require(info["paired_evm_sidechain_id"] == 2015 and info["paired_evm_chain_id"] == 51385 and
                info["paired_evm_network_id"] == status["network_id"], "Wrong private V3 RPC identity")
    report["superseded_work_rejected"] = True
    report["first_anchored"] = report["transition"]["blockHash"][2:]
    record(WINDOW, report["first_anchored"], "verified-test-registration")
    require(evm.eth_getCode(token, hex(prior["height"])) == "0x", "Activation rewrote the preceding block")
    mine(rpc)
    record(WINDOW + 1, produce(rpc, evm, OTHER, report), "verified-test-registration")
    save(out, report)


def vault(rpc, evm, report, pending, outstanding, liquid, *, anchor=None):
    status, state = phase(rpc, evm, report, "verified-test-registration")
    require(state["treasury"] == pending + outstanding == RESERVATION and state["pending"] == pending and
            state["outstanding"] == outstanding and state["reserved"] == 0 and
            state["reference"] == (rpc.getblockcount() if anchor is None else anchor), "Vault accounting mismatch")
    token = "0x" + state["token"]
    data = "0x70a08231" + report["owner"][2:].rjust(64, "0")
    require(int(evm.eth_call({"to": token, "data": data}, "latest"), 16) == liquid, "Wrong LTC balance")
    history(evm, report)
    return status["tip"]


def deposit(rpc, evm, report, password):
    rpc.createwallet(WALLET, False, False, "", False, True, True)
    funding = mine(rpc, destination=address(rpc)["scriptPubKey"])
    for _ in range(100):
        mine(rpc)
    rpc.syncwithvalidationinterfacequeue()
    coin = {"txid": funding.vtx[0].hash, "vout": 0}
    owner = report["owner"]
    raw = rpc.createlip005deposit(report["evm"]["registration"], rpc.getbestblockhash(), program(owner[2:]),
                                  RESERVATION, [coin], DEPOSIT_FEE, address(rpc)["scriptPubKey"])
    signed = rpc.signrawtransactionwithwallet(raw["hex"])
    require(signed["complete"], "Deposit signing failed")
    txid = report["deposit_txid"] = rpc.sendrawtransaction(signed["hex"])
    block = mine(rpc)
    require(len(block.vtx) == 2 and block.vtx[1].hash == txid and
            registration(rpc, report["evm"])["vaultbalance"] == RESERVATION, "Missing LIP005 deposit")
    for _ in range(22):
        mine(rpc)
    require(rpc.gettxout(txid, 0)["confirmations"] == 23, "Wrong pending deposit depth")
    report["pending"] = produce(rpc, evm, OTHER, report)
    vault(rpc, evm, report, RESERVATION, 0, 0)
    print("Deposit pending at 23 confirmations", txid, flush=True)
    mature = mine(rpc)
    require(rpc.gettxout(txid, 0)["confirmations"] == 24, "Wrong mature deposit depth")
    produce(rpc, evm, OTHER, report)
    vault(rpc, evm, report, 0, RESERVATION, 0)
    token = "0x" + report["profile"]["token"]
    claim = send(evm, owner, password, 2, "0x1e83409a" + owner[2:].rjust(64, "0"), token)
    report["claim"], report["claim_fee_atoms"] = pay_fee(rpc, evm, report, owner, claim)
    report["claim_anchor"] = rpc.getblockcount()
    report["selected"] = vault(rpc, evm, report, 0, RESERVATION, RESERVATION)
    print("Claimed", RESERVATION, "litoshis, fee", report["claim_fee_atoms"], flush=True)

    rpc.invalidateblock(mature.hash)
    # A nonce read must reconcile the parent even before any status or vault RPC.
    require(int(evm.eth_getTransactionCount(owner, "latest"), 16) == 2, "Stale nonce after rollback")
    require(vault(rpc, evm, report, RESERVATION, 0, 0) == report["pending"] and
            evm.eth_getTransactionReceipt(claim) is None and
            balance(evm, FEE_MINER) == report["deployment_fee_atoms"] + report["transition_fee_atoms"],
            "Claim or fee survived rollback")
    rpc.reconsiderblock(mature.hash)
    require(rpc.getbestblockhash() == mature.hash, "Maturity block not restored")
    # Reconsidering known blocks can advance the validated tip before the
    # best-header counter. No EVM work should be issued until they match.
    chain = rpc.getblockchaininfo()
    if chain["headers"] < chain["blocks"]:
        assert_raises_rpc_error(-9, "expected a synchronized private BIP8 Signet parent",
                                evm.litedriveevm_createauxblock, OTHER)
        mine(rpc)
        chain = rpc.getblockchaininfo()
    require(chain["headers"] == chain["blocks"] and
            rpc.getblockhash(report["claim_anchor"]) == mature.hash, "Reconsideration failed")


def settled(rpc, evm, report):
    token = "0x" + report["profile"]["token"]
    for entry in report["vote_blocks"]:
        height = hex(entry["height"])
        block = evm.eth_getBlockByNumber(height, False)
        require(block["hash"] == "0x" + entry["hash"] and block["stateRoot"] == "0x" + entry["root"]
                and (evm.eth_getCode(token, height) != "0x") == entry["active"],
                f"Activation history changed at EVM height {entry['height']}")
    fees = report["deployment_fee_atoms"] + report["transition_fee_atoms"] + report["claim_fee_atoms"]
    require(vault(rpc, evm, report, 0, RESERVATION, RESERVATION,
                  anchor=report["claim_anchor"]) == report["selected"] and
            evm.eth_getTransactionReceipt(report["claim"]["transactionHash"]) == report["claim"] and
            balance(evm, FEE_MINER) == fees and balance(evm, report["owner"]) == subsidy(1) - fees and
            int(evm.eth_getTransactionCount(report["owner"], "latest"), 16) == 3, "Claim replay mismatch")
    check_native(rpc, report)


def main():
    opts = options()
    # The EVM starts before running() initializes the Litecoin test framework.
    PortSeed.n = 0
    out = opts.output.resolve()
    report = initialize(opts.bindir, opts.source, out)
    # Advance only the isolated engine's simulated post-genesis clock.
    report["evm_clock"] = 1798329700
    refuse(opts, out, report["evm_clock"], "Choose either -bip8standalone or all three private validator options.", f"-bip8runtime={opts.runtime.resolve()}")
    for option in ("-networkactive=1", "-reindex-litedriveevm=1", "-litedriveevmperpetual=0"):
        refuse(opts, out, report["evm_clock"], "Private DRIVE requires isolated, EVM-only Signet 012e", option)
    refuse(opts, out, report["evm_clock"], "Experimental DRIVE issuance is disabled in this build.", "-litedriveevmstandalone=1")
    # The snapshot verifier has exited. No validator is running and its
    # directory, port, and contract runtime are absent from the EVM options.
    with pair(opts, out, None, report["evm_clock"]) as evm:
        password = standalone(None, evm, report)
    print("Mined 101 standalone blocks before attaching Litecoin", flush=True)
    with pair(opts, out, None, report["evm_clock"]) as evm:
        status, _ = phase(None, evm, report, "awaiting-verified-registration")
        require(status["tip"] == report["standalone_tip"] and status["state_root"] == report["standalone_root"]
                and balance(evm, FEE_MINER) == report["deployment_fee_atoms"]
                and int(evm.eth_getTransactionCount(report["owner"], "latest"), 16) == 1,
                "Detached restart changed history, rewards or nonce")
        history(evm, report)
        report["detached_restart_verified"] = True
    with running(opts.bindir, out, report) as rpc:
        with pair(opts, out, rpc, report["evm_clock"]) as evm:
            activate(opts, rpc, evm, out, report, password)
            deposit(rpc, evm, report, password)
            settled(rpc, evm, report)
            report["reorg_verified"] = True
            save(out, report)
    refuse(opts, out, report["evm_clock"], "cannot detach the verified private Signet parent")
    report["detach_refused"] = True
    with running(opts.bindir, out, report) as rpc:
        with pair(opts, out, rpc, report["evm_clock"]) as evm:
            settled(rpc, evm, report)
            require(rpc.verifychain(4, 0), "Litecoin verification failed")
            report["restart_verified"] = True
            save(out, report)
            print("Verified registration, rewards, deposit, claim, reorg and restart", report["selected"])


if __name__ == "__main__":
    main()
