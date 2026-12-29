#!/usr/bin/env python3
"""Register LiteDrive EVM beside LIP007 v3 and settle a private Signet withdrawal."""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from evm_issuance import ATOMS, HALVINGS, INITIAL_SUBSIDY, INTERVAL, MATURITY, PREMINE, PREMINE_RECIPIENT, issued, subsidy
from rehearse_bip8 import require
from rehearse_lip007 import MINIMUM, SLOT as NATIVE_SLOT, WINDOW
from rehearse_peg import DEPOSIT_FEE, NET, RESERVATION, SHARE, THRESHOLD, VOTE_CHECKPOINTS, VOTING_WINDOW, WALLET
from rehearse_peg import address, check_vote, check_voting_profile, initialize, mine, registration, running, save
from test_framework.lip007 import GENESIS, HEADER, RULES, check_owned_payout, work_hash
from test_framework.authproxy import JSONRPCException
from test_framework.messages import COIN, hash256, tx_from_hex
from test_framework.script import CScript, OP_RETURN
from test_framework.util import assert_raises_rpc_error

SLOT = 8
GWEI = 10**9
SPEND_FIXTURE_RECIPIENT = "acd4fb2e5246cfe90f41e9be507b559d0991867c"
TARGET = 2**255 - 1


def program(address):
    raw = bytes.fromhex(address)
    require(len(raw) == 20, "Expected a 20-byte EVM address")
    return hashlib.sha256(b"\x14" + raw + b"\x75\x00").hexdigest()


def check_profile(profile, *, spend_fixture=False):
    manifest = bytes.fromhex(profile["manifest"])
    rules = hash256(b"LIP5/rules" + manifest)
    recipient = profile["premine_recipient"]
    require(recipient == (SPEND_FIXTURE_RECIPIENT if spend_fixture else PREMINE_RECIPIENT),
            "Unexpected private Signet premine recipient")
    root = profile["genesis_state_root"]
    require(len(bytes.fromhex(recipient)) == 20 and recipient not in ("00" * 20, profile["owner"], profile["token"])
            and len(bytes.fromhex(root)) == 32 and int(root, 16), "Missing dedicated private premine")
    expected = {b"LiteDrive-EVM-LIP007-private-issuance-v3", b"lip007=1", b"drivefees=miner100",
                b"premine=%d" % (PREMINE // ATOMS), b"vesting=none", b"initial_subsidy=%d" % (INITIAL_SUBSIDY // ATOMS),
                b"halving_interval=%d" % INTERVAL, b"halvings=%d" % HALVINGS, b"first_paid_height=1",
                b"schedule=halvings-permanent-tail", b"closed_subsidy=0",
                b"premine_recipient=" + recipient.encode(), b"genesis_state_root=" + root.encode(),
                b"producer=100", b"foundation=0", b"subsidy_maturity=%d" % MATURITY}
    require(expected <= set(manifest.split()), "Wrong LiteDrive profile")
    require(profile["rules"] == rules.hex() and profile["genesis"] == hash256(b"LIP7/genesis" + rules).hex(),
            "LiteDrive rules or genesis commitment mismatch")
    require(profile["program"] == program(profile["owner"]), "Wrong LiteDrive recipient program")


def rlp_field(value):
    if isinstance(value, int):
        value = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if len(value) == 1 and value[0] < 128:
        return value
    if len(value) <= 55:
        return bytes([0x80 + len(value)]) + value
    return bytes([0xb8, len(value)]) + value  # Withdrawal calldata fits in one length byte.


def check_envelope(report, height, ref, raw):
    """Check the signed type-2 transaction itself, without a LiteDrive block-body wrapper."""
    profile = report["profile"]
    if height in (101, 103):
        # claim(address)
        data = bytes.fromhex("1e83409a") + bytes(12) + bytes.fromhex(profile["owner"])
    else:
        # requestWithdrawal(uint64,uint64,bytes,uint64,uint32)
        dest = bytes.fromhex(report["recipient_script"] if height == 102 else report["retirement_destination"]["scriptPubKey"])
        args = (NET, SHARE, 160, int(height == 104), ref, len(dest))
        data = bytes.fromhex("62f5e6f0") + b"".join(arg.to_bytes(32, "big") for arg in args) + dest.ljust(32, b"\0")
    fields = (profile["chain_id"], height - 101, GWEI, 2 * GWEI, 300000, bytes.fromhex(profile["token"]), 0, data)
    check_signed_fields(raw, fields, 1 if height in (101, 103) else 2)


def check_signed_fields(raw, fields, width):
    prefix = b"".join(rlp_field(field) for field in fields) + b"\xc0"  # Empty access list
    head = bytes([2, 0xf7 + width]) + (len(raw) - 2 - width).to_bytes(width, "big") + prefix
    require(raw.startswith(head), "Unexpected EIP-1559 terms or calldata")
    sig = raw[len(head):]
    require(sig and sig[0] in (0x80, 1), "Missing signature parity")
    sig = sig[1:]
    for _ in range(2):
        require(sig and 0 < sig[0] <= 0xa0, "Invalid RLP signature field")
        width = 1 if sig[0] < 0x80 else 1 + sig[0] - 0x80
        require(width <= len(sig), "Truncated signature")
        if sig[0] >= 0x80:
            require(width > 1 and sig[1] and rlp_field(sig[1:width]) == sig[:width], "Noncanonical signature")
        sig = sig[width:]
    require(not sig, "Trailing transaction data")


def check_issuance(report, state):
    # The selected peg history leaves the genesis allocation untouched.
    height = state["evm_height"]
    if state["committed"]["phase"] == "closed":
        # The retirement request at 104 was the last rewarding block.
        require(height >= 105, "Premature closure")
        height = report["retirement"]["proposal"]["evm_height"]
    require(state["issued_atoms"] == str(issued(height)) and
            state["premine_balance_atoms"] == str(PREMINE) and state["premine_nonce"] == 0,
            "Premine or cumulative DRIVE issuance changed")
    if height == 0:
        require(state["state_root"] == report["profile"]["genesis_state_root"] and
                state["reward_queue"]["count"] == 0 and state["vault"] == state["spendable"] == 0, state)


def check_premine(rpc, evm, report):
    profile = report["profile"]
    genesis = report["activated"]["evm"]
    allocation = evm(rpc, "premine")
    if not report["spend_fixture"]:
        require(allocation == {"recipient": PREMINE_RECIPIENT, "genesis_root": genesis["state_root"],
                               "balance_atoms": str(PREMINE), "nonce": 0, "total_issued_atoms": str(PREMINE)},
                "Wrong allocation or unexpected transaction in the private genesis")
        require(evm(rpc, "state") == genesis, "Checking the allocation changed the ledger")
        report["premine_allocation"] = allocation
        print(f"Verified {PREMINE // ATOMS:,} DRIVE at 0x{allocation['recipient']} with nonce zero", flush=True)
        return

    # The signed transfer runs only in the independently registered fixture.
    spend = allocation
    fees = spend["fees"]
    cost = 21_000 * 2 * GWEI
    require(spend["height"] == spend["replayed"] == 1 and spend["mode"] == 0 and
            spend["recipient"] == profile["premine_recipient"] != spend["miner"] and
            spend["genesis_root"] == genesis["state_root"] != spend["state_root"] and
            spend["before_atoms"] == str(PREMINE) and spend["after_atoms"] == "0" and
            spend["destination_atoms"] == str(PREMINE - cost) and spend["miner_atoms"] == str(cost) and
            spend["total_issued_atoms"] == str(issued(1)) and spend["token_supply"] == 0 and
            spend["unlock_height"] == 101, spend)
    require(fees["base_fee_atoms"] == fees["priority_fee_atoms"] == str(cost // 2) and
            fees["producer_credit_atoms"] == fees["sender_debit_atoms"] == fees["charged_atoms"] == str(cost) and
            fees["miner_subsidy_atoms"] == fees["subsidy_atoms"] == str(subsidy(1)) and
            fees["foundation_subsidy_atoms"] == "0" and fees["balance_deltas_checked"], fees)

    wire = bytes.fromhex(spend["wire"])
    header, body = wire[:HEADER.size], wire[HEADER.size:]
    count, size = struct.unpack_from("<II", body)
    require(count == 1 and len(body) == 8 + size, "Expected one premine transfer")
    fields = (profile["chain_id"], 0, GWEI, GWEI * 2, 21_000, bytes.fromhex(spend["destination"]), PREMINE - cost, b"")
    check_signed_fields(body[8:], fields, 1)
    decision = report["registration_decision"]
    _, _, _, _, _, _, _, stamp, _, _, _, _, nonce = HEADER.unpack(header)
    expected = HEADER.pack(1, 0, bytes.fromhex(report["evm"]["registration"]), 1, bytes.fromhex(profile["genesis"]),
                           decision["height"], bytes.fromhex(decision["activation"])[::-1], stamp,
                           TARGET.to_bytes(32, "little"), hash256(b"LIP7/tx" + body),
                           bytes.fromhex(program(spend["miner"])), 0, nonce)
    require(header == expected and hash256(b"LIP7/id" + header).hex() == spend["id"] and
            int.from_bytes(work_hash(header, 1), "little") <= TARGET, "Invalid premine spend proof")
    require(evm(rpc, "state") == genesis, "Premine test branch leaked into the peg trial")
    report["premine_spend"] = spend
    print(f"Spent the full {PREMINE // ATOMS:,} DRIVE at height 1 including gas. Vault remained empty", flush=True)


def check_proof(report, job, reply, ref):
    """Independently reconstruct the LIP007 header, body, work and selected branch."""
    proofs = report.setdefault("proofs", [])
    profile = report["profile"]
    reg = report["evm"]["registration"]
    require((job["registration"], job["genesis"], job["rules"]) == (reg, profile["genesis"], profile["rules"]),
            "Proof request changed registration or profile")
    n = len(job["blocks"])
    require(job["blocks"] == [row["wire"] for row in proofs[:n]], "Different EVM proof history")
    previous = proofs[n - 1]["id"] if n else profile["genesis"]
    work = int(proofs[n - 1]["chainwork"]) if n else 0
    if "mine" not in job:
        require((reply["id"], reply["height"], reply["chainwork"]) == (previous, n, str(work)), reply)
        return
    height = n + 1
    request = job["mine"]
    txs = [bytes.fromhex(tx) for tx in request["transactions"]]
    require(len(txs) == int(101 <= height <= 104), "Unexpected number of EVM transactions")
    if txs:
        check_envelope(report, height, ref, txs[0])
    body = struct.pack("<I", len(txs)) + b"".join(struct.pack("<I", len(tx)) + tx for tx in txs)
    wire = bytes.fromhex(reply["block"])
    header = wire[:HEADER.size]
    mode = n % 2
    target = TARGET
    if height > 60:
        # The rehearsal spans one 60-block retarget, using 59 intervals of 42 seconds.
        elapsed = proofs[59]["time"] - proofs[0]["time"]
        target = min(TARGET, TARGET * max(59 * 42, 4 * elapsed) // (4 * 59 * 42))
    miner = request["miner"]
    stamp = request["time"]
    nonce = HEADER.unpack(header)[-1] if mode == 0 else 0
    expected = HEADER.pack(1, mode, bytes.fromhex(reg), height, bytes.fromhex(previous), ref,
                           bytes.fromhex(job["tip"])[::-1], stamp, target.to_bytes(32, "little"),
                           hash256(b"LIP7/tx" + body), bytes.fromhex(miner), 0, nonce)
    require(request["mode"] == mode and wire.startswith(expected + body), "Unexpected LIP007 header or body")
    child = hash256(b"LIP7/id" + header)
    proof = wire[HEADER.size + len(body):]
    share = header
    if mode:
        share = proof[:80]
        length, = struct.unpack_from("<I", proof, 80)
        coinbase = proof[84:84 + length]
        require(proof[84 + length:] == b"\x00" and share[4:36] == bytes.fromhex(job["tip"])[::-1] and
                share[36:68] == hash256(coinbase), "Wrong auxiliary parent or merkle root")
        tx = tx_from_hex(coinbase.hex())
        commit = CScript([OP_RETURN, b"LIP7" + bytes.fromhex(reg) + child])
        require(tx.serialize_without_witness() == coinbase and
                sum(v.scriptPubKey == commit and v.nValue == 0 for v in tx.vout) == 1, "Wrong AuxPoW commitment")
    else:
        require(not proof, "Unexpected native proof suffix")
    require(int.from_bytes(work_hash(share, 1), "little") <= target, "Insufficient proof")
    work += (1 << 256) // (target + 1)
    require(reply["id"] == reply["mined"] == child.hex() and reply["height"] == height and
            reply["chainwork"] == str(work), "LIP007 ID or chainwork mismatch")
    row = {"height": height, "id": child.hex(), "mode": mode, "miner": miner, "time": stamp,
           "chainwork": str(work), "wire": reply["block"]}
    if n < len(proofs):
        require(proofs[n] == row, "Remining changed a restored LIP007 proof")
    else:
        proofs.append(row)


def check_fees(report, state):
    height = state["evm_height"]
    require(1 <= height <= 106 and state["replayed"] == height, "Incomplete EVM proof replay")
    if state["lip007_id"] == report.get("rival", {}).get("id"):
        require(height == 103 and state["state_root"] == report["rival"]["root"] and not state["receipts"] and
                state["fees"]["miner_subsidy_atoms"] == str(subsidy(height)) and state["fees"]["charged_atoms"] == "0",
                "Unmatched sibling changed during replay")
        return
    proof = report["proofs"][height - 1]
    producer = state["producer"]
    require((proof["id"], proof["chainwork"], proof["mode"], proof["miner"]) ==
            (state["lip007_id"], state["chainwork"], state["mode"], program(producer)), "Unbound producer")
    fees = state["fees"]
    receipts = state["receipts"]
    paid = 101 <= height <= 104
    require(len(receipts) == int(paid), "Unexpected EVM receipts")
    gas = sum(item["gas_used"] for item in receipts)
    require(gas == fees["gas_used"] and bool(gas) == paid, fees)
    if paid:
        require(producer != report["profile"]["owner"], "Fee payer is mining their own transaction")
        if height == 102:
            require(producer != report["at_24"]["evm"]["producer"], "Expected a distinct AuxPoW producer")

    # The first 100 blocks are empty. The EIP-1559 target is 15M gas per block.
    base = GWEI
    for parent in range(1, height):
        used = report["proofs"][parent - 1].get("gas_used", 0)
        base -= base * (15_000_000 - used) // 15_000_000 // 8
    require(proof.setdefault("gas_used", gas) == gas and fees["balance_deltas_checked"], "Changed gas or balances")
    priority = min(GWEI, 2 * GWEI - base)
    reward = 0 if state["committed"]["phase"] == "closed" else subsidy(height)
    charged = gas * (base + priority)
    require(fees["foundation_balance_before_atoms"] == fees["foundation_balance_after_atoms"],
            "Unexpected foundation payment")
    earned_at = height - MATURITY
    mature = report["proofs"][earned_at - 1]["miner"] if earned_at > 0 else None
    expected = {
        "base_fee_atoms": gas * base, "priority_fee_atoms": gas * priority, "charged_atoms": charged,
        "producer_credit_atoms": charged, "sender_debit_atoms": charged,
        "subsidy_atoms": reward, "miner_subsidy_atoms": reward, "foundation_subsidy_atoms": 0,
        "producer_matured_atoms": subsidy(earned_at) if mature == proof["miner"] else 0,
        "sender_matured_atoms": subsidy(earned_at) if paid and mature == report["profile"]["program"] else 0,
    }
    require(all(fees[key] == str(value) for key, value in expected.items()), (height, fees, expected))


def check_proof_rpc(rpc, report):
    """Test proof selection alone. Neither competing branch is sent to the EVM."""
    proofs, profile = report["proofs"], report["profile"]
    reg = report["evm"]["registration"]
    job = {"registration": reg, "genesis": profile["genesis"], "rules": profile["rules"],
           "tip": rpc.getbestblockhash(), "blocks": []}
    first, second = (bytearray.fromhex(row["wire"]) for row in proofs[:2])
    verify = rpc.testlip007evmwork
    assert_raises_rpc_error(-25, "Expected active LiteDrive EVM registration", verify,
                            {**job, "registration": report["scope"]["registration"]})
    assert_raises_rpc_error(-25, "Stale Litecoin tip", verify, {**job, "tip": rpc.getblockhash(0)})
    header = list(HEADER.unpack_from(first))
    for field, bad in ((9, bytes(32)), (11, 1)):
        modified = header.copy()
        modified[field] = bad
        broken = HEADER.pack(*modified) + first[HEADER.size:]
        assert_raises_rpc_error(-25, "Invalid LIP007 EVM block", verify, {**job, "blocks": [broken.hex()]})
    second[HEADER.size + 4 + 36] ^= 1  # AuxPoW parent merkle root
    assert_raises_rpc_error(-25, "Invalid LIP007 EVM work", verify, {**job, "blocks": [first.hex(), second.hex()]})
    # Changing the raw claim while retaining the header commitment also fails.
    changed = bytearray.fromhex(proofs[100]["wire"])
    changed[-1] ^= 1
    assert_raises_rpc_error(-25, "Invalid LIP007 EVM block", verify,
                            {**job, "blocks": [p["wire"] for p in proofs[:100]] + [changed.hex()]})

    # Mine a sibling of block one, then give that branch a faster first
    # epoch. Its 61st block should outrank the original 62-block history.
    mine_job = {"mode": 1, "miner": profile["program"], "time": proofs[0]["time"],
                "transactions": [], "previous": profile["genesis"]}
    sibling = rpc.testlip007evmwork({**job, "blocks": [first.hex()], "mine": mine_job})
    winner = min(proofs[0]["id"], sibling["mined"])
    require(sibling["id"] == winner and sibling["chainwork"] == "2", sibling)
    tie = rpc.testlip007evmwork({**job, "blocks": [sibling["block"], first.hex()]})
    require(tie["id"] == winner, "Tie changed with arrival order")
    branch = [p["wire"] for p in proofs[:62]] + [sibling["block"]]
    previous = sibling["mined"]
    for height in range(2, 62):
        mine_job.update(mode=height % 2, time=proofs[0]["time"] + height - 1, previous=previous)
        fork = rpc.testlip007evmwork({**job, "blocks": branch, "mine": mine_job})
        previous = fork["mined"]
        branch.append(fork["block"])
        if height <= 60:
            require(fork["id"] == proofs[61]["id"], "Weaker branch selected before retarget")
    best = rpc.testlip007evmwork({**job, "blocks": branch})
    require(best["id"] == previous and best["height"] == 61 and
            int(best["chainwork"]) == 128 > int(proofs[61]["chainwork"]), best)
    report["proof_regressions"] = {"tie": tie, "shorter_greater_work": best,
                                   "original_work": proofs[61]["chainwork"], "invalid_cases": 6}
    print("Verified proof rejection, tie order and shorter branch with more work", flush=True)


def proposal(slot, name, genesis, rules):
    payload = b"LIP5\x01\x01" + bytes([slot, len(name)]) + name
    payload += bytes.fromhex(genesis + rules) + struct.pack("<HB", 1, 1)
    return CScript([OP_RETURN, payload])


def check_native(rpc, report):
    """The parent tip advances, but the unmined v3 branch and vault must stay put."""
    scope, start = report["scope"], report["start"]
    native = registration(rpc, scope)
    require(native["slot"] == NATIVE_SLOT and native["state"] == "active", native)
    require(native["proposal"] == proposal(NATIVE_SLOT, b"Signet v3", GENESIS, RULES).hex(), native)
    require(native["vaultbalance"] == 0 and native["outpoint"] is None and
            native["authorized"] is None and not native["pending"] and native["vote"] is None, native)
    identity = {"origin": native["origin"], "activation": native["activation"]}
    require(report.setdefault("native_registration", identity) == identity, "Slot 7 registration changed")
    tip = rpc.getlip007info(scope)
    require(tip["state"] == "active" and tip["eligible"] and not tip["syncing"], tip)
    require(tip["tips"]["sidechain"] == start["tips"]["sidechain"] and
            tip["heights"]["sidechain"] == start["heights"]["sidechain"] == 1 and
            tip["reference"] == start["reference"], tip)
    require(tip["tips"]["litecoin"] == native["bestblock"] and
            tip["litecoinlag"] == native["height"] - start["reference"]["height"], tip)
    return tip


def register(rpc, out, report, *, before_decision=None, on_vote=None):
    peg = rpc.getlip005info()
    params = peg["parameters"]
    require(peg["nextactive"] and peg["activationheight"] == 432 and
            rpc.getdeploymentinfo()["deployments"]["lip005"]["type"] == "bip8", peg)
    require(peg["slots"][SLOT] is None, "EVM slot already occupied")
    check_voting_profile(params)
    require((params["lifecyclewindow"], params["lifecyclethreshold"], params["depositconfirmations"]) ==
            (WINDOW, MINIMUM, 24), params)
    require(check_native(rpc, report) == report["start"], "Wrong v3 starting tip")
    profile = report["profile"]
    script = proposal(SLOT, b"LiteDrive EVM", profile["genesis"], profile["rules"])
    origin = mine(rpc, script=script)
    network = bytes.fromhex(rpc.getblockhash(0))[::-1]
    reg = hash256(b"LIP5/reg" + network + bytes([SLOT]) + bytes.fromhex(origin.hash)[::-1] + struct.pack("<I", 1))
    scope = report["evm"] = {"networkgenesis": network.hex(), "registration": reg.hex()}
    require(rpc.getlip005info()["slots"][SLOT] == reg.hex() != report["scope"]["registration"], scope)
    record = registration(rpc, scope)
    require(record["proposal"] == script.hex() and record["origin"] == {"blockhash": origin.hash, "vout": 1}, record)
    vote = record["vote"]
    require(vote["action"] == "activate" and vote["lastvote"] == record["height"] + WINDOW, vote)
    report["registration_proposal"] = record
    report["registration_checks"] = []
    ack = bytes.fromhex(vote["ackscript"])
    if on_vote is not None:
        on_vote(0)
    for offset in range(1, WINDOW + 1):
        mine(rpc, script=ack if offset <= MINIMUM else None)
        if offset in (MINIMUM - 1, MINIMUM, WINDOW - 1):
            pending = registration(rpc, scope)
            require(pending["state"] == "proposed" and pending["activation"] is None and
                    pending["vote"]["approvals"] == min(offset, MINIMUM), pending)
            approvals = pending["vote"]["approvals"]
            report["registration_checks"].append({"height": pending["height"], "approvals": approvals})
            print("Slot", SLOT, "approvals", approvals, "at", pending["height"], flush=True)
            if offset == WINDOW - 1 and before_decision is not None:
                before_decision()
        if on_vote is not None and offset < WINDOW:
            on_vote(offset)
    active = registration(rpc, scope)
    require(active["state"] == "active" and active["activation"] == rpc.getbestblockhash() and
            active["height"] == vote["lastvote"] and active["vote"] is None and active["vaultbalance"] == 0, active)
    report["registration_decision"] = active
    check_native(rpc, report)
    save(out, report)
    print("Activated LiteDrive EVM at", active["height"], reg.hex(), flush=True)


@contextmanager
def litedrive(binary, runtime, report, archive, *, main_sequence=True):
    """Persist the original wires and miner addresses. Re-execute them on a cold start."""
    command = [binary, runtime]
    if report["spend_fixture"]:
        command.append("--premine-spend-fixture")
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            encoding="utf8", bufsize=1)
    history = None
    last_node = None

    def call(rpc, cmd, *, expected_error=None, **params):
        nonlocal history, last_node
        if cmd == "activate" and archive.exists():
            params["archive"] = json.loads(archive.read_text(encoding="utf8"))
        if cmd not in ("profile", "activate"):
            tip = rpc.getbestblockhash()
            if last_node is not rpc or history["bestblock"] != tip:
                reg = report["evm"]["registration"]
                # The proposal fixes the decision height. A reorg can change
                # its hash while keeping the exact same registration.
                height = report["registration_decision"]["height"]
                decision = rpc.getblockhash(height) if rpc.getblockcount() >= height else None
                exported = None
                if decision is not None:
                    try:
                        exported = rpc.dumplip005history(reg, decision, tip)
                    except JSONRPCException as exc:
                        if exc.error["code"] != -25 or exc.error["message"] not in (
                                "Registration activation is not on the active chain",
                                "Block did not activate this LIP005 registration"):
                            raise
                if exported is None:
                    history = {"bestblock": tip, "decision": None, "path": None}
                else:
                    require(exported["bestblock"] == tip and exported["height"] == rpc.getblockcount(), exported)
                    history = {**exported, "decision": decision}
                last_node = rpc
            params["path"] = history["path"]
            params["decision"] = history["decision"]
        message = {"cmd": cmd, **params}
        mined = []
        while True:
            proc.stdin.write(json.dumps(message, default=float) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            require(line, f"LiteDrive stopped during {cmd}")
            reply = json.loads(line)
            if "rpc" not in reply:
                if reply.get("error") == "unsupported peg rules" and expected_error is None:
                    raise AssertionError(f"LiteDrive rejected the parent rules. Check that the EVM binary supports "
                                         f"{THRESHOLD} votes in {VOTING_WINDOW} blocks.")
                require(reply.get("error") == expected_error, (cmd, reply.get("error"), expected_error))
                if expected_error is not None:
                    require("archive" not in reply, "Rejected operation replaced the archive")
                    return reply
                # A rejected proposal can have a valid proof but no accepted
                # EVM transition. Publish proofs only for committed candidates.
                for job, solution in mined:
                    check_proof(report, job, solution, history["height"])
                if main_sequence and reply.get("eligible") and "evm_height" in reply:
                    check_issuance(report, reply)
                    if reply["evm_height"]:
                        check_fees(report, reply)
                if "archive" in reply:
                    saved = reply.pop("archive")
                    require(saved["registration"] == report["evm"]["registration"] and
                            saved["rules"] == report["profile"]["rules"], "Archive lost its registration")
                    pending = archive.with_suffix(".tmp")
                    pending.write_text(json.dumps(saved) + "\n", encoding="utf8")
                    pending.replace(archive)
                return reply
            method = reply["rpc"]
            require(method in ("getblockhash", "getblockchaininfo", "getblockheader", "getbestblockhash",
                               "getblockcount", "gettxout", "getlip005info", "getlip005registration",
                               "getlip005events", "testlip007evmwork"), method)
            try:
                result = getattr(rpc, method)(*reply["params"])
            except JSONRPCException as exc:
                if (method != "testlip007evmwork" or exc.error["code"] != -8 or
                        exc.error["message"] != "LIP007 EVM replay byte limit exceeded"):
                    raise
                message = {"archive_limit": True}
                continue
            if (main_sequence and method == "testlip007evmwork" and
                    cmd in ("mine", "propose") and "mine" in reply["params"][0]):
                mined.append((reply["params"][0], result))
            message = {"result": result}

    try:
        yield call
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        finally:
            proc.stdout.close()
    require(proc.returncode == 0, "LiteDrive did not exit cleanly")


def check_state(rpc, evm, report, stage, *, mine_block=False, pending=0, spendable=0, reserved=0, authorized=None):
    parent = registration(rpc, report["evm"])
    result = evm(rpc, "mine" if mine_block else "state")
    vault = pending + spendable + reserved
    require((parent["vaultbalance"], parent["authorized"]) == (vault, authorized), parent)
    expected = {"vault": vault, "pending": pending, "spendable": spendable, "reserved": reserved}
    require(result["eligible"] and all(result[key] == value for key, value in expected.items()), (stage, result, expected))
    projection = result["projected"]
    require(projection["height"] == parent["height"] and projection["hash"] == parent["bestblock"] and
            projection["authorized"] == authorized and projection["vault"] == vault, projection)
    if result["evm_height"]:
        require(result["token_supply"] == spendable + reserved and result["token_balance"] == spendable and
                result["token_reserved"] == reserved and result["unclaimed"] == 0, result)
    report[stage] = {"parent": parent["bestblock"], "evm": result}


def activate(rpc, evm, report):
    record = report["registration_decision"]
    origin = record["origin"]
    reg = report["evm"]["registration"]
    activation = record["activation"]
    origin_height = report["registration_proposal"]["height"]
    result = evm(rpc, "activate", registration=reg, activation=activation, origin=origin["blockhash"],
                 vout=origin["vout"], originheight=origin_height, activationheight=record["height"])
    require(result["ok"], result)
    if "activated" not in report:
        assert_raises_rpc_error(-25, "Stale Litecoin tip", rpc.dumplip005history,
                                reg, activation, origin["blockhash"])
        assert_raises_rpc_error(-25, "Block did not activate this LIP005 registration", rpc.dumplip005history,
                                reg, origin["blockhash"], rpc.getbestblockhash())
        report["activation"] = result
        check_state(rpc, evm, report, "activated")
        check_premine(rpc, evm, report)


def deposit(rpc, evm, out, report):
    reg = report["evm"]["registration"]
    program = report["profile"]["program"]
    rpc.createwallet(WALLET, False, False, "", False, True, True)
    script = address(rpc)["scriptPubKey"]
    change = address(rpc)["scriptPubKey"]
    payout = address(rpc)
    report.update(recipient=payout["address"], recipient_script=payout["scriptPubKey"])
    funding = mine(rpc, destination=script)
    for _ in range(100):
        mine(rpc)
    rpc.syncwithvalidationinterfacequeue()
    coin = {"txid": funding.vtx[0].hash, "vout": 0}
    utxo = rpc.gettxout(coin["txid"], 0, False)
    amount = 50 * COIN
    require(utxo["coinbase"] and utxo["confirmations"] == 101 and utxo["value"] * COIN == amount and
            utxo["scriptPubKey"]["hex"] == script, utxo)
    draft = evm(rpc, "deposit", **coin, amount=amount, script=script, change=change, net=RESERVATION, fee=DEPOSIT_FEE)
    tip = rpc.getbestblockhash()
    raw = rpc.createlip005deposit(reg, tip, program, RESERVATION, [coin], DEPOSIT_FEE, change)
    require(draft["tx"] == raw["hex"], "LiteDrive and Litecoin deposit bytes differ")
    signed = rpc.signrawtransactionwithwallet(draft["tx"])
    require(signed["complete"], signed)
    txid = rpc.sendrawtransaction(signed["hex"])
    block = mine(rpc)
    require(len(block.vtx) == 2 and block.vtx[1].hash == txid, "Deposit missing from block")
    record = registration(rpc, report["evm"])
    require(record["vaultbalance"] == RESERVATION and record["outpoint"] == {"txid": txid, "vout": 0}, record)
    report["deposit"] = {"funding": coin, "height": record["height"], "block": block.hash, "txid": txid,
                         "template": draft["tx"], "signed": signed["hex"]}
    for _ in range(22):
        mine(rpc)
    require(rpc.gettxout(txid, 0)["confirmations"] == 23, "Wrong pending depth")
    check_state(rpc, evm, report, "at_23", mine_block=True, pending=RESERVATION)
    mine(rpc)
    require(rpc.gettxout(txid, 0)["confirmations"] == 24, "Wrong maturity depth")
    early = evm(rpc, "state")
    require(early["committed"] == report["at_23"]["evm"]["committed"] and early["pending"] == RESERVATION and
            early["spendable"] == early["token_supply"] == early["projected"]["pending"] == 0 and
            early["projected"]["outstanding"] == RESERVATION, early)
    report["before_credit"] = early
    check_state(rpc, evm, report, "at_24", mine_block=True, spendable=RESERVATION)
    mature = report["at_24"]["evm"]
    require(report["at_23"]["evm"]["evm_height"] == 1 and mature["evm_height"] == 101 and
            len(mature["receipts"]) == 1 and
            mature["receipts"][0]["success"] and mature["receipts"][0]["gas_used"] > 0, mature)
    # A second claim reverts on a disposable EVM fork but still pays for
    # gas. Verify that a branch switch removes and restores this credit.
    fork = evm(rpc, "fee_fork")
    amounts = fork["fees"]
    paid = int(amounts["base_fee_atoms"]) + int(amounts["priority_fee_atoms"])
    require(fork["reverted"] and fork["wrong_producer_rejected"] and
            int(amounts["base_fee_atoms"]) > 0 and int(amounts["priority_fee_atoms"]) > 0 and
            paid == int(amounts["sender_debit_atoms"]) == int(amounts["producer_credit_atoms"]) ==
            int(amounts["charged_atoms"]) and fork["producer"] != report["profile"]["owner"] and
            int(fork["restored_work"]) == 208 > int(fork["displaced_work"]) == 206 and
            len({fork["charged_block"], fork["restored"], fork["displaced_by"]}) == 3, fork)
    report["fee_fork"] = fork
    require(evm(rpc, "state") == mature, "Competing fee test changed the live EVM branch")
    print("Verified reverted-call DRIVE fee, branch switch and single credit on replay", flush=True)
    check_nonces(rpc, evm, report)
    check_native(rpc, report)
    save(out, report)
    print("LiteDrive deposit", txid, "pending at 23 and mature at 24 confirmations", flush=True)


def check_nonces(rpc, evm, report):
    """Sign four withdrawals on a disposable branch, then replay through exhaustion."""
    dest = bytes.fromhex(report["recipient_script"])
    reg = bytes.fromhex(report["evm"]["registration"])
    owner = bytes.fromhex(report["profile"]["program"])
    result = evm(rpc, "nonces", payoutscript=dest.hex())
    require(result["exhausted"] and result["unchanged"] and result["height"] == result["replayed"] == 105 and
            result["reserved"] == 4_004_000 and len(result["requests"]) == 4, result)
    gap = 0x0102030405060708
    for height, nonce in enumerate((gap, gap + 1, 2**64 - 2, 2**64 - 1), start=102):
        row = result["requests"][height - 102]
        terms = (struct.pack("<32sQIB", owner, nonce, rpc.getblockcount(), len(dest)) + dest +
                 struct.pack("<QQ", 1_000_000, 1000))
        require(row["height"] == height and int(row["nonce"]) == nonce and int(row["next"]) == nonce + 1 and
                row["gas_used"] > 0 and row["id"] == hash256(b"LIP5/request" + reg + terms).hex(), row)
    require(evm(rpc, "state") == report["at_24"]["evm"], "Withdrawal test changed the selected branch")
    report["nonce_regression"] = result
    print("Verified full-width withdrawal nonces, exhaustion and replay", flush=True)


def check_rewards(rpc, evm, report):
    result = evm(rpc, "rewards")
    require(result["height"] == 202 and int(result["chainwork"]) == 404 and result["replayed"], result)
    require(len(result["miners"]) == 2, result)
    for mode, original in enumerate((report["at_24"]["evm"], report["proposal"])):
        row = result["miners"][mode]
        transfer, matured = row["fee_spend"], row["subsidy_spend"]
        earned = int(original["fees"]["producer_credit_atoms"])
        require(row["mode"] == mode and original["producer"] == row["producer"] and
                int(row["earned_atoms"]) == earned == int(transfer["value_atoms"]) + int(transfer["fee_atoms"]) and
                int(transfer["value_atoms"]) > 0 and transfer["height"] == 104 - mode and
                int(transfer["before_atoms"]) - int(transfer["after_atoms"]) == earned and
                transfer["producer"] != row["producer"] and transfer["gas_used"] == 21000, row)
        require(row["early_rejected"] and matured["height"] == 201 + mode and
                int(matured["value_atoms"]) == subsidy(matured["height"] - MATURITY) and
                matured["producer"] == row["producer"] and int(matured["fee_atoms"]) > 0 and
                matured["before_atoms"] == matured["after_atoms"] and matured["gas_used"] == 21000, row)
    mixed = result["mixed"]
    require(mixed["height"] == 105 and mixed["senders"] == 2 and mixed["zero_tip"] and mixed["self_mined"] and
            len(bytes.fromhex(mixed["created"])) == 20 and mixed["fees"]["foundation_subsidy_atoms"] == "0", mixed)
    report["reward_spends"] = result
    print("Both miners spent their fees and matured subsidies at 201/202. Mixed EVM block passed", flush=True)


def check_deposit_reorg(rpc, evm, report):
    # The withdrawal at EVM 102 spends a credit committed by EVM 101. At 23
    # confirmations neither the credit nor any descendant may survive.
    maturity = rpc.getbestblockhash()
    before = report["proposal"]
    rpc.invalidateblock(maturity)
    require(rpc.gettxout(report["deposit"]["txid"], 0)["confirmations"] == 23, "Lost the deposit itself")
    reverted = evm(rpc, "state")
    parent = report["at_23"]["evm"]
    require(reverted["state_root"] == parent["state_root"] and reverted["lip007_id"] == parent["lip007_id"] and
            reverted["committed"] == parent["committed"] and reverted["reverted_checkpoints"] == 101 and
            reverted["token_balance"] == reverted["token_reserved"] == reverted["token_supply"] == 0, reverted)
    rpc.reconsiderblock(maturity)
    require(rpc.getbestblockhash() == maturity, "Original maturity block missing")
    # Connect a new parent if reconsideration left best-headers one block behind.
    if rpc.getblockchaininfo()["headers"] != rpc.getblockcount():
        mine(rpc)
    restored = evm(rpc, "state")
    require(all(restored[key] == before[key] for key in
                ("state_root", "lip007_id", "fees", "receipts", "committed", "token_reserved", "chainwork")) and
            restored["replayed"] == 102, "Dependent spend failed automatic reselection")
    report["deposit_reorg"] = {"rollback": reverted, "reselected": restored}
    print("Restored the 23-confirmation state and reselected the original claim and reservation", flush=True)


def top_up(rpc, evm, report):
    # Use the first deposit's confirmed funding change, not its treasury output.
    coin = {"txid": report["deposit"]["txid"], "vout": 2}
    utxo = rpc.gettxout(coin["txid"], coin["vout"], False)
    change = address(rpc)["scriptPubKey"]
    draft = evm(rpc, "deposit", **coin, amount=int(utxo["value"] * COIN),
                script=utxo["scriptPubKey"]["hex"], change=change, net=RESERVATION, fee=DEPOSIT_FEE)
    raw = rpc.createlip005deposit(report["evm"]["registration"], rpc.getbestblockhash(),
                                 report["profile"]["program"], RESERVATION, [coin], DEPOSIT_FEE, change)
    require(draft["tx"] == raw["hex"] and raw["vaultbalanceafter"] == 2 * RESERVATION, raw)
    signed = rpc.signrawtransactionwithwallet(draft["tx"], [], "ALL")
    require(signed["complete"], signed)
    report["top_up"] = {"txid": rpc.sendrawtransaction(signed["hex"]), "net": RESERVATION}


def vote(rpc, out, report, stage, ack):
    reg = report["evm"]["registration"]
    ref = stage["proposal_height"]
    bundle = stage["bundle"]
    print("Voting for LiteDrive withdrawal", bundle, flush=True)
    for score in range(1, THRESHOLD + 1):
        block = mine(rpc, script=ack)
        if score == 1 and stage is report:
            txid = report["top_up"]["txid"]
            record = registration(rpc, report["evm"])
            require(len(block.vtx) == 2 and block.vtx[1].hash == txid and
                    record["outpoint"] == {"txid": txid, "vout": 0} and record["vaultbalance"] == 2 * RESERVATION,
                    "Top-up did not replace the treasury during voting")
            report["top_up"]["height"] = record["height"]
        if score in VOTE_CHECKPOINTS:
            state = rpc.getlip005bundle(reg, bundle, block.hash)
            height = ref + score
            require(state["height"] == height, state)
            approved = check_vote(state, ref, score)
            require(registration(rpc, report["evm"])["authorized"] == (bundle if approved else None), state)
            stage["scores"].append({"height": height, "score": score, "block": block.hash})
            print("Slot", SLOT, "score", score, "at", height, flush=True)
            save(out, report)


def withdraw(rpc, evm, out, report):
    reg = report["evm"]["registration"]
    dest = bytes.fromhex(report["recipient_script"])
    program = bytes.fromhex(report["profile"]["program"])
    ref = rpc.getblockcount()
    result = evm(rpc, "propose", payoutscript=dest.hex())
    require(result["evm_height"] == 102 and result["token_reserved"] == RESERVATION and result["token_balance"] == 0 and
            len(result["receipts"]) == 1 and result["receipts"][0]["success"] and
            result["receipts"][0]["gas_used"] > 0 and result["receipts"][0]["logs"] > 0, result)
    terms = struct.pack("<32sQIB", program, 0, ref, len(dest)) + dest + struct.pack("<QQ", NET, SHARE)
    request = hash256(b"LIP5/request" + bytes.fromhex(reg) + terms)
    payload = b"LIP5\x01\x05" + bytes.fromhex(reg) + b"\x01" + request + terms + struct.pack("<QQ", NET, SHARE)
    require(result["proposal"] == CScript([OP_RETURN, payload]).hex(), "Unexpected LiteDrive withdrawal terms")
    report["proposal"] = result
    check_rewards(rpc, evm, report)
    check_deposit_reorg(rpc, evm, report)
    ref = rpc.getblockcount()
    first = mine(rpc, script=bytes.fromhex(result["proposal"]))
    bundle = hash256(b"LIP5/bundle" + bytes.fromhex(reg) + bytes.fromhex(first.hash)[::-1] + struct.pack("<I", 1)).hex()
    state = rpc.getlip005bundle(reg, bundle, first.hash)
    require(state["score"] == 0 and state["payout"] == NET and state["fee"] == SHARE and
            state["proposal"] == result["proposal"], state)
    report.update(request=request.hex(), proposal=result, proposal_height=ref + 1, proposal_hash=first.hash,
                  bundle=bundle, scores=[])
    check_state(rpc, evm, report, "reserved", reserved=RESERVATION)
    check_proof_rpc(rpc, report)
    ballot = evm(rpc, "ballot", bundle=bundle)
    ack = bytes.fromhex(ballot["ack"])
    require(ack == CScript([OP_RETURN, b"LIP5\x01\x06" + bytes.fromhex(reg) + b"\x01" + bytes.fromhex(bundle)]),
            "Unexpected LiteDrive vote")
    report["ballot"] = ballot
    save(out, report)
    top_up(rpc, evm, report)
    vote(rpc, out, report, report, ack)
    approved = evm(rpc, "state")
    require(approved["committed"] == result["committed"] and approved["reserved"] == RESERVATION and
            approved["projected"]["outstanding"] == 2 * RESERVATION and
            approved["projected"]["authorized"] == bundle, approved)
    report["approved"] = {"parent": rpc.getbestblockhash(), "evm": approved}
    rival = report["rival"] = evm(rpc, "rival")
    require(rival["height"] == 103 and int(rival["chainwork"]) > int(approved["chainwork"]) and
            rival["authorized"] == bundle and evm(rpc, "state")["lip007_id"] == result["lip007_id"], rival)
    check_native(rpc, report)
    save(out, report)
    print("Unmatched heavier branch deferred while the payout authorization is live", flush=True)


def settle(rpc, evm, out, report):
    reg, bundle = report["evm"]["registration"], report["bundle"]
    # Compare the two possible final blocks of this authorization. The
    # winner on unused expiry must be deferred again when a payment survives.
    for _ in range(WINDOW - 1):
        mine(rpc)
    before = registration(rpc, report["evm"])
    payout = evm(rpc, "payout")
    raw = rpc.createlip005payout(reg, bundle, before["bestblock"])
    require(before["authorized"] == bundle and raw["hex"] == payout["tx"] and raw["fee"] == SHARE and
            raw["vaultbalanceafter"] == RESERVATION and raw["vaultinput"]["txid"] == report["top_up"]["txid"], raw)
    expired = mine(rpc)
    winner = evm(rpc, "state")
    require(winner["reverted_checkpoints"] == 1 and winner["lip007_id"] == report["rival"]["id"] and
            winner["committed"]["authorized"] == bundle and
            not winner["committed"]["authorization_matched"] and winner["projected"]["authorized"] is None and
            winner["token_reserved"] == 0 and winner["unclaimed"] == RESERVATION and
            winner["token_supply"] == 2 * RESERVATION, winner)
    report["expiry"] = winner
    rpc.invalidateblock(expired.hash)
    require(registration(rpc, report["evm"]) == before, "Did not undo unused expiry")
    restored = evm(rpc, "state")
    require(restored["reverted_checkpoints"] == 2 and restored["lip007_id"] == report["proposal"]["lip007_id"] and
            restored["reserved"] == RESERVATION, restored)
    print("Unused expiry selected the heavier sibling. Undo restored the matching withdrawal", flush=True)

    paid = mine(rpc, payout={"id": reg, "bundle": bundle})
    require(len(paid.vtx) == 2 and paid.vtx[1].serialize().hex() == payout["tx"], "Mined payout differs")
    require(paid.vtx[0].vout[0].nValue == 50 * COIN + SHARE, "Incorrect Litecoin miner fee")
    payment = report["payment"] = {"height": before["height"] + 1, "block": paid.hash, "txid": paid.vtx[1].hash,
                                   "hex": payout["tx"], "received": NET, "fee": SHARE}
    record = registration(rpc, report["evm"])
    require(record["outpoint"] == {"txid": payment["txid"], "vout": 1} and
            record["vaultbalance"] == RESERVATION and record["authorized"] is None, record)
    require(rpc.gettxout(report["top_up"]["txid"], 0) is None, "Spent treasury still available")
    output = rpc.gettxout(payment["txid"], 0)
    require(output["value"] * COIN == NET and output["scriptPubKey"]["hex"] == report["recipient_script"], output)
    check_owned_payout(rpc, report["recipient"], payment["txid"], NET, 1)
    require(rpc.getbalance() * COIN == 50 * COIN - 2 * DEPOSIT_FEE - SHARE - RESERVATION,
            "Wallet and remaining treasury disagree")
    prior = report["before_settlement"] = evm(rpc, "state")
    require(prior["committed"] == restored["committed"] and prior["reserved"] == RESERVATION and
            prior["projected"]["reserved"] == 0 and prior["projected"]["vault"] == RESERVATION, prior)
    check_state(rpc, evm, report, "settled", mine_block=True, spendable=RESERVATION)
    save(out, report)
    print("Paid at the last eligible block and retained the top-up in the treasury", flush=True)

    rpc.invalidateblock(paid.hash)
    require(registration(rpc, report["evm"]) == before, "Treasury and authorization not restored")
    require(rpc.gettxout(paid.vtx[1].hash, 0, False) is None, "Disconnected payout remains confirmed")
    undo = evm(rpc, "state")
    require(undo["reverted_checkpoints"] == 1 and undo["state_root"] == restored["state_root"] and
            undo["projected"]["vault"] == 2 * RESERVATION and undo["reserved"] == RESERVATION, undo)
    report["rollback"] = {"parent": rpc.getbestblockhash(), "evm": undo}
    rpc.reconsiderblock(paid.hash)
    chain = rpc.getblockchaininfo()
    require(chain["bestblockhash"] == paid.hash and chain["blocks"] == payment["height"], chain)
    report["after_reconsider"] = {k: chain[k] for k in ("bestblockhash", "blocks", "headers")}
    save(out, report)
    print("Payment reconsidered. Restarting Litecoin before selecting retained work", flush=True)


def retire(rpc, evm, out, report):
    reg = report["evm"]["registration"]
    mine(rpc, script=CScript([OP_RETURN, b"LIP5\x01\x02" + bytes.fromhex(reg)]))
    vote_record = registration(rpc, report["evm"])["vote"]
    require(vote_record["action"] == "retire", vote_record)
    ack = bytes.fromhex(vote_record["ackscript"])
    for i in range(WINDOW):
        mine(rpc, script=ack if i < MINIMUM else None)
    record = registration(rpc, report["evm"])
    require(record["state"] == "retiring" and record["height"] == vote_record["lastvote"] and
            record["vaultbalance"] == RESERVATION, record)
    # Sign a fresh request for the entire remainder in retirement. Vaulted
    # LTC pays only the separate Litecoin settlement fee. Gas stays in DRIVE.
    # check_owned_payout also checks lifetime receipts for each address.
    recipient = report["retirement_destination"] = address(rpc)
    require(recipient["address"] != report["recipient"], "Expected a fresh retirement destination")
    result = evm(rpc, "propose", payoutscript=recipient["scriptPubKey"])
    require(result["evm_height"] == 104 and result["committed"]["phase"] == "retiring" and
            result["token_reserved"] == RESERVATION and result["token_balance"] == 0 and
            result["receipts"][0]["success"], result)
    first = mine(rpc, script=bytes.fromhex(result["proposal"]))
    bundle = hash256(b"LIP5/bundle" + bytes.fromhex(reg) + bytes.fromhex(first.hash)[::-1] + struct.pack("<I", 1)).hex()
    final = report["retirement"] = {"proposal": result, "proposal_height": rpc.getblockcount(),
                                    "bundle": bundle, "scores": []}
    support = evm(rpc, "ballot", bundle=bundle)
    vote(rpc, out, report, final, bytes.fromhex(support["ack"]))
    draft = evm(rpc, "payout")
    template = rpc.createlip005payout(reg, bundle, rpc.getbestblockhash())
    require(draft["tx"] == template["hex"] and template["fee"] == SHARE and
            template["vaultbalanceafter"] == 0, template)
    paid = mine(rpc, payout={"id": reg, "bundle": bundle})
    require(len(paid.vtx) == 2 and paid.vtx[1].serialize().hex() == draft["tx"] and
            len(paid.vtx[1].vout) == 1 and paid.vtx[1].vout[0].nValue == NET and
            rpc.getlip005info()["slots"][SLOT] is None, "Final payment did not close slot 8")
    check_owned_payout(rpc, recipient["address"], paid.vtx[1].hash, NET, 1)
    require(rpc.getbalance() * COIN == 50 * COIN - 2 * (DEPOSIT_FEE + SHARE), "Wrong final wallet balance")
    final["payment"] = {"txid": paid.vtx[1].hash, "block": paid.hash, "received": NET, "fee": SHARE}
    closing = evm(rpc, "state")
    require(closing["committed"] == result["committed"] and closing["projected"]["phase"] == "closed" and
            closing["projected"]["vault"] == 0, closing)
    closed = final["closed"] = evm(rpc, "mine")
    require(closed["committed"]["phase"] == "closed" and closed["evm_height"] == 105 and
            closed["token_supply"] == closed["token_reserved"] == closed["pending"] == 0 and
            not closed["receipts"] and closed["fees"]["subsidy_atoms"] == "0", closed)
    queue = closed["reward_queue"]
    # Block 105 closes the slot. Rewards from blocks 6 through 104 are still queued.
    require(queue == {"count": 99, "first_unlock": 106, "last_unlock": 204,
                      "total_atoms": str(issued(104) - issued(5))}, queue)
    drain = final["closed_rewards"] = evm(rpc, "closed_rewards")
    require(drain == {"height": 204, "matured": 99, "total_atoms": queue["total_atoms"],
                      "issued_atoms": str(issued(104)), "unchanged_issuance": True} and
            evm(rpc, "state") == closed, drain)
    print("Retirement paid the remainder and all 99 prior subsidies matured on an empty test branch", flush=True)
    save(out, report)

    profile = report["profile"]
    # Reuse even the same genesis. The original registration is still
    # independently replayable and cannot process any more transactions.
    origin = mine(rpc, script=proposal(SLOT, b"LiteDrive EVM", profile["genesis"], profile["rules"]))
    successor = hash256(b"LIP5/reg" + bytes.fromhex(report["evm"]["networkgenesis"]) + bytes([SLOT]) +
                        bytes.fromhex(origin.hash)[::-1] + struct.pack("<I", 1)).hex()
    require(successor != reg and rpc.getlip005info()["slots"][SLOT] == successor, "Wrong successor identity")
    new_scope = {"registration": successor}
    ack = bytes.fromhex(registration(rpc, new_scope)["vote"]["ackscript"])
    for i in range(WINDOW):
        mine(rpc, script=ack if i < MINIMUM else None)
    new = registration(rpc, new_scope)
    require(new["state"] == "active" and new["vaultbalance"] == 0 and new["outpoint"] is None and
            not new["pending"] and new["authorized"] is None, new)
    job = {"registration": successor, "genesis": profile["genesis"], "rules": profile["rules"],
           "activation": new["activation"], "tip": rpc.getbestblockhash(), "blocks": []}
    fresh = rpc.testlip007evmwork(job)
    require(fresh["height"] == 0 and fresh["chainwork"] == "0" and fresh["id"] == profile["genesis"], fresh)
    assert_raises_rpc_error(-25, "Invalid LIP007 EVM work", rpc.testlip007evmwork,
                            {**job, "blocks": [report["proofs"][0]["wire"]]})
    old = {**job, "registration": reg, "activation": report["registration_decision"]["activation"],
           "blocks": [p["wire"] for p in report["proofs"]]}
    assert_raises_rpc_error(-25, "Closed LiteDrive EVM registration requires empty blocks", rpc.testlip007evmwork,
                            {**old, "mine": {"mode": 1, "time": report["proofs"][-1]["time"] + 42,
                                             "miner": profile["program"], "transactions": ["01"]}})
    extended = evm(rpc, "mine")
    require(extended["evm_height"] == 106 and extended["committed"]["phase"] == "closed" and
            extended["committed"]["vault"] == extended["token_supply"] == 0 and
            not extended["receipts"] and extended["fees"]["subsidy_atoms"] == "0", extended)
    final.update(successor=successor, fresh=fresh, extended=extended)
    report["native_after"] = check_native(rpc, report)
    save(out, report)
    print("Reused slot 8 with zero inherited work and extended only the empty original history", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", required=True, type=Path, help="Directory containing litecoind and litecoin-cli")
    parser.add_argument("--source", required=True, type=Path, help="Stopped slot 7 vote from rehearse_lip007.py")
    parser.add_argument("--output", required=True, type=Path, help="New directory for a disposable copy and report")
    parser.add_argument("--evm-binary", required=True, type=Path, help="LiteDrive private Signet test executable")
    parser.add_argument("--runtime", required=True, type=Path, help="VaultedLTC runtime")
    parser.add_argument("--scenario", default="lifecycle",
                        choices=("lifecycle", "conditional", "recovery", "reorg", "owners", "retry", "sync", "fixture-sync"),
                        help="Only fixture-sync uses the separate test-key registration for a signed premine spend")
    opts = parser.parse_args()
    out = opts.output.resolve()
    report = initialize(opts.bindir, opts.source, out)
    report["spend_fixture"] = opts.scenario == "fixture-sync"
    # initialize() also reports a native v3 transaction fee. Slot 7 stays idle here.
    del report["sidechain_transaction_fee"]
    # The offline parent uses median-time-past + 1. Give both voting rounds
    # enough clock range while preserving the normal future-time rules.
    conf = out / "node/litecoin.conf"
    old_clock = report["node_mocktime"]
    report["node_mocktime"] += 24000
    conf.write_text(conf.read_text().replace(f"mocktime={old_clock}", f'mocktime={report["node_mocktime"]}'))
    archive = out / "evm-blocks.json"

    def reopen(path, *, main_sequence=True):
        return litedrive(opts.evm_binary.resolve(), opts.runtime.resolve(), report, path,
                         main_sequence=main_sequence)

    with ExitStack() as driver:
        evm = driver.enter_context(reopen(archive))
        with running(opts.bindir, out, report) as rpc:
            report["profile"] = evm(rpc, "profile")
            check_profile(report["profile"], spend_fixture=report["spend_fixture"])
            register(rpc, out, report)
            activate(rpc, evm, report)
            deposit(rpc, evm, out, report)
            if opts.scenario == "conditional":
                from evm_proposal_checks import check_conditional_proposal
                report["conditional"] = check_conditional_proposal(rpc, evm, report)
                require(rpc.verifychain(4, 0), "Litecoin verifychain failed")
                save(out, report)
                print("PASS: opposition released exactly one of eight proposal slots", flush=True)
                return
            if opts.scenario in ("recovery", "reorg", "retry", "sync", "fixture-sync"):
                report["proposal"] = evm(rpc, "propose", payoutscript=report["recipient_script"])
                require(report["proposal"]["token_reserved"] == RESERVATION, "Expected a signed reservation")
                save(out, report)
            if opts.scenario in ("owners", "reorg", "retry"):
                driver.close()
                with reopen(archive, main_sequence=False) as branch:
                    activate(rpc, branch, report)
                    if opts.scenario == "owners":
                        from evm_owner_checks import check_owners as check
                    elif opts.scenario == "reorg":
                        from evm_reorg_checks import check_reorgs as check
                    else:
                        from evm_branch_checks import check_retry as check
                    report[opts.scenario] = check(rpc, branch, report)
                    require(rpc.verifychain(4, 0), "Litecoin verifychain failed")
                    save(out, report)
                    print("PASS: private Signet", opts.scenario, flush=True)
                return
            if opts.scenario in ("sync", "fixture-sync"):
                from evm_sync_checks import check_sync
                report["sync"] = check_sync(opts, out, report, rpc, evm, reopen, activate)
                save(out, report)
                print("PASS: independent parent and EVM synchronization and restart", flush=True)
                return
            if opts.scenario == "lifecycle":
                withdraw(rpc, evm, out, report)
                settle(rpc, evm, out, report)
        if opts.scenario == "recovery":
            from evm_recovery_checks import check_recovery
            driver.close()

            check_recovery(opts.bindir, out, report, archive, reopen, activate)
            save(out, report)
            print("PASS: deferred proofs, Litecoin readiness and bounded restartable forks", flush=True)
            return
        with running(opts.bindir, out, report) as rpc:
            chain = rpc.getblockchaininfo()
            require(chain["headers"] == chain["blocks"] == report["payment"]["height"] and
                    chain["bestblockhash"] == report["payment"]["block"], chain)
            check_state(rpc, evm, report, "reconnected", spendable=RESERVATION)
            restored = report["reconnected"]["evm"]
            settled = report["settled"]["evm"]
            require(restored == settled and restored["evm_height"] == len(report["proofs"]) == 103, restored)
            require(evm(rpc, "state") == restored, "Duplicate EVM settlement")
            print("Reconnected the retained EVM block after Litecoin restart without mining", flush=True)
            save(out, report)
            # Restart just the EVM while this Litecoin process stays alive.
            driver.close()
            with litedrive(opts.evm_binary.resolve(), opts.runtime.resolve(), report, archive) as fresh:
                activate(rpc, fresh, report)
                recovered = fresh(rpc, "state")
                require(recovered == restored and recovered["replayed"] == 103 and
                        rpc.getbestblockhash() == report["payment"]["block"], recovered)
                report["evm_restart"] = recovered
                print("Cold EVM restart restored both branches and identical state from original proofs", flush=True)
                save(out, report)
                retire(rpc, fresh, out, report)
                from evm_reorg_checks import check_closure_rollback
                report["closure_rollback"] = check_closure_rollback(rpc, fresh, report)
                report["native_after"] = check_native(rpc, report)
            require(rpc.verifychain(4, 0), "Litecoin verifychain failed")
            report["verified_height"] = rpc.getblockcount()
    report["verifychain"] = True
    save(out, report)
    print("PASS: LiteDrive EVM round trip, reorg and Litecoin restart with LIP007 v3 intact", flush=True)


if __name__ == "__main__":
    main()
