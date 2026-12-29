#!/usr/bin/env python3
"""Offline private-Signet LIP005/LIP007 wallet round trip. Test coins only."""
import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import time

from rehearse_bip8 import CHALLENGE, RULES, node, require
from test_framework.blocktools import add_witness_commitment, create_block
from test_framework.lip005_deposits import review
from test_framework.lip007 import APPROVAL_SCORE as THRESHOLD, HEADER, PAYOUT_WINDOW, VOTING_WINDOW, solve
from test_framework.messages import COIN, CTxOut, hash256
from test_framework.script import CScript, OP_RETURN
from test_framework.util import PortSeed, get_rpc_proxy, rpc_url

NET = 10 * COIN
SHARE = COIN // 100
RESERVATION = NET + SHARE
DEPOSIT_FEE = 10000
# Include the old 50% boundary and both sides of the current authorization threshold.
VOTE_CHECKPOINTS = sorted({1, 100, 1000, *range(5000, THRESHOLD, 5000),
                           VOTING_WINDOW // 2, THRESHOLD - 1, THRESHOLD})
# Mining at MTP+1 advances time by one second per six blocks. Allow a minute for setup.
VOTE_CLOCK_STEP = (THRESHOLD + 5) // 6 + 60
WALLET = "peg-rehearsal"


def check_voting_profile(params):
    require((params["approvalscore"], params["votingwindow"], params["payoutwindow"]) ==
            (THRESHOLD, VOTING_WINDOW, PAYOUT_WINDOW), params)


def check_vote(bundle, proposal_height, score):
    """Check a continuous run of support votes starting just after proposal."""
    require(bundle["heightproposed"] == proposal_height and bundle["score"] == score, bundle)
    require(bundle["lastvote"] == proposal_height + VOTING_WINDOW, bundle)
    approved = score == THRESHOLD
    require(bundle["approvedheight"] == (proposal_height + score if approved else None), bundle)
    require(bundle["lastpayout"] == (proposal_height + score + PAYOUT_WINDOW if approved else None), bundle)
    return approved


def save(out, report):
    (out / "report.json").write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf8")


def initialize(bindir, source, out, fee=0):
    require(0 <= fee < 50 * COIN - RESERVATION - DEPOSIT_FEE, "Fee outside test funding range")
    source = source.resolve()
    require(not out.exists() and source not in out.parents, "Choose a fresh output folder")
    vote = json.loads((source / "registration.json").read_text())
    require(vote["restart_verified"] and vote["tip"]["eligible"] and vote["tip"]["state"] == "active", "Inactive snapshot")
    scope = vote["scope"]
    original = source / "node"
    config = (original / "litecoin.conf").read_text()
    require(config.splitlines() == ["signet=1", "networkactive=0", "listen=0", "dnsseed=0",
            "discover=0", "listenonion=0", "disablewallet=1", "assumevalid=0", "[signet]",
            "connect=0", "signetlegacy=1", "signetchallenge=" + CHALLENGE,
            "lip007registration=" + scope["registration"]], "Use a stopped, isolated vote snapshot")
    require((original / "signet/debug.log").read_text().rstrip().endswith("Shutdown: done"), "Source still in use")
    require(not list(original.rglob("wallet.dat")), "Expected a wallet-free snapshot")
    out.mkdir(parents=True)
    data = out / "node"
    shutil.copytree(original, data)
    with node(bindir, data) as cli:
        require(cli("getlip007info", scope) == vote["tip"], "Saved LIP007 tip differs")
        header = cli("getblockheader", vote["tip"]["tips"]["litecoin"])
    # Mine at MTP+1. This node's fixed test clock covers the full vote without
    # changing the host clock, protocol windows, or permitted block time range.
    clock = header["time"] + 4500
    config = config.replace("disablewallet=1", f"disablewallet=0\nmocktime={clock}")
    (data / "litecoin.conf").write_text(config, encoding="ascii")
    report = {"scope": scope, "start": vote["tip"], "node_mocktime": clock,
              "units": "litoshis", "deposit_amount": RESERVATION + fee, "deposit_fee": DEPOSIT_FEE,
              "net": NET, "payout_fee": SHARE, "sidechain_transaction_fee": fee}
    save(out, report)
    return report


@contextmanager
def running(bindir, out, report):
    data = out / "node"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    common = ["-signet", f"-datadir={data}", f"-rpcport={port}"]
    with (out / "process.log").open("a") as log:
        proc = subprocess.Popen([bindir / "litecoind", *common, "-printtoconsole=0", "-networkactive=0",
                                 "-listen=0", "-connect=0", "-dnsseed=0", "-discover=0", "-listenonion=0",
                                 "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1"], stdout=log, stderr=log)
        rpc = None
        try:
            deadline = time.monotonic() + 180
            while True:
                if proc.poll() is not None:
                    raise RuntimeError("Startup failed. See process.log")
                ready = subprocess.run([bindir / "litecoin-cli", *common, "getblockcount"], capture_output=True, timeout=90)
                if ready.returncode == 0:
                    break
                require(time.monotonic() < deadline, "RPC startup timed out")
                time.sleep(0.25)
            PortSeed.n = 0
            rpc = get_rpc_proxy(rpc_url(str(data), 0, "signet", f"127.0.0.1:{port}"), 0, timeout=600)
            chain = rpc.getblockchaininfo()
            net = rpc.getnetworkinfo()
            require(chain["chain"] == "signet" and chain["signet_challenge"] == CHALLENGE, "Wrong Signet")
            require(not net["networkactive"] and not net["connections"], "Node is not offline")
            require(rpc.getlip005info()["slots"][7] == report["scope"]["registration"], "Registration changed")
            yield rpc
        finally:
            if proc.poll() is None:
                if rpc is not None:
                    subprocess.run([bindir / "litecoin-cli", *common, "stop"], capture_output=True, timeout=180, check=True)
                else:
                    proc.terminate()
                proc.wait(timeout=180)
            if rpc is not None:
                require(proc.returncode == 0, "Node failed to stop cleanly")


def mine(rpc, *, script=None, destination=None, payout=None):
    req = {"rules": RULES}
    if payout:
        req["lip005"] = {"tip": rpc.getbestblockhash(), "scripts": [], "payouts": [payout]}
    t = rpc.getblocktemplate(req)
    block = create_block(tmpl=t, ntime=t["mintime"], txlist=[tx["data"] for tx in t["transactions"]])
    coinbase = block.vtx[0]
    coinbase.vout[0].nValue = t["coinbasevalue"]
    if destination is not None:
        coinbase.vout[0].scriptPubKey = bytes.fromhex(destination)
    if script is not None:
        coinbase.vout.append(CTxOut(0, script))
    add_witness_commitment(block)
    block.solve()
    result = rpc.submitblock(block.serialize().hex())
    require(result is None, (t["height"], result))
    return block


def address(rpc):
    return rpc.getaddressinfo(rpc.getnewaddress("", "bech32"))


def registration(rpc, scope):
    return rpc.getlip005registration(scope["registration"], rpc.getbestblockhash())


def side(rpc, scope, miner, *, transaction=None, proof=None):
    info = rpc.getlip007info(scope)
    require(info["eligible"] and not info["syncing"], info)
    job = rpc.getlip007job(scope, info["tips"], 0, miner)
    raw = bytes.fromhex(transaction["hex"]) if transaction else b""
    body = struct.pack("<II", 1, len(raw)) + raw if raw else bytes(4)
    fee = struct.unpack_from("<B32s33sQQH", raw)[4] if raw else 0
    require(bytes.fromhex(job["body"]) == body and job["fees"] == fee, "Unexpected transaction set or fee")
    header = solve(bytes.fromhex(job["header"]), 8, job["target"])
    fields = HEADER.unpack(header)
    require(fields[9] == hash256(b"LIP7/tx" + body), "Wrong body commitment")
    require(fields[10] == bytes.fromhex(miner) and fields[11] == fee, "Header fee or miner mismatch")
    child = hash256(b"LIP7/id" + header).hex()
    reply = rpc.submitlip007work(scope, job["jobid"], header[-8:].hex())
    require(reply["status"] == "accepted" and reply["child"] == child, reply)
    info = rpc.getlip007info(scope)
    require(info["litecoinlag"] == 0 and info["tips"]["sidechain"] == reply["child"], info)
    require(info["heights"]["sidechain"] == fields[3], "Unexpected sidechain height")
    if proof is not None:
        proof.update(block=child, height=fields[3], signed_fee=fee, job_fee=job["fees"],
                     header_fee=fields[11], header_miner=fields[10].hex(), header=header.hex(),
                     transaction_count=1 if raw else 0, body_commitment=fields[9].hex())
    return info["tips"]


def check_balance(rpc, scope, tips, owner, spendable=0, reserved=0, pending=0, immature=0):
    acc = rpc.getlip007account(scope, tips, owner)
    require(tuple(acc[k] for k in ("spendable","reserved","pending","immature")) ==
            (spendable, reserved, pending, immature), acc)
    return acc


def confirm_fee(rpc, report, signed, tips):
    scope, sender, miner = report["scope"], report["owner"], report["reward"]
    fee = report["sidechain_transaction_fee"]
    require(sender != miner and signed["fee"] == fee, "Unexpected sender, miner or signed fee")
    before = check_balance(rpc, scope, tips, sender, spendable=report["deposit_amount"])
    proof = report["fee_proof"] = {"before": check_balance(rpc, scope, tips, miner)}
    tips = side(rpc, scope, miner, transaction=signed, proof=proof)
    require(proof["signed_fee"] == fee, "Signed transaction fee differs from request")
    sender_after = check_balance(rpc, scope, tips, sender, reserved=RESERVATION)
    report["reserved"] = sender_after
    debit = before["spendable"] - sender_after["spendable"] - sender_after["reserved"]
    credited = check_balance(rpc, scope, tips, miner, immature=fee)
    proof.update(sender_fee_debit=debit, at_inclusion=credited)
    require(debit == fee == credited["immature"], "Fee debit and miner credit differ")
    if not fee:
        return tips

    maturity = rpc.getlip005info()["parameters"]["rewardmaturity"]
    require(maturity == 100, maturity)
    # Attribute the fee to just one block. A separate control program mines the
    # following empty jobs, so no subsequent reward can mask a short payment.
    control = report["control"]
    check_balance(rpc, scope, tips, control)
    print("Fee block", proof["height"], "debited", debit, "miner immature", credited["immature"], flush=True)
    for offset in range(1, maturity + 1):
        tips = side(rpc, scope, control)
        if offset in (maturity - 1, maturity):
            height = rpc.getlip007info(scope)["heights"]["sidechain"]
            require(height == proof["height"] + offset, height)
            mature = offset == maturity
            acc = check_balance(rpc, scope, tips, miner, immature=0 if mature else fee,
                                spendable=fee if mature else 0)
            proof["at_maturity" if mature else "before_maturity"] = {"height":height, "account":acc}
            check_balance(rpc, scope, tips, control)
            check_balance(rpc, scope, tips, sender, reserved=RESERVATION)
            print("Sidechain height", height, "miner immature", acc["immature"],
                  "spendable", acc["spendable"], flush=True)
    require(acc["spendable"] == fee == proof["header_fee"] == proof["job_fee"], "Short fee payment")
    require(acc["spendable"] + sender_after["reserved"] == registration(rpc, scope)["vaultbalance"],
            "Miner credit and reservation do not reconcile with the vault")
    proof["credited_percent"] = 100 * acc["spendable"] // fee
    return tips


def fund(rpc, out, report):
    amount = report["deposit_amount"]
    fee = report["sidechain_transaction_fee"]
    scope = report["scope"]
    require(rpc.getlip007info(scope) == report["start"], "Expected the activated height-1 sidechain")
    check_voting_profile(rpc.getlip005info()["parameters"])
    require(registration(rpc, scope)["vaultbalance"] == 0, "Expected an empty vault")
    rpc.createwallet(WALLET, False, False, "", False, True, True)
    funding = address(rpc)
    payout = address(rpc)
    witness = "21" + address(rpc)["pubkey"] + "ac"
    owner = hashlib.sha256(bytes.fromhex(witness)).hexdigest()
    miner_witness = "21" + address(rpc)["pubkey"] + "ac"
    reward = hashlib.sha256(bytes.fromhex(miner_witness)).hexdigest()
    control = hashlib.sha256(bytes.fromhex("21" + address(rpc)["pubkey"] + "ac")).hexdigest()
    require(len({owner, reward, control}) == 3, "Programs must be distinct")
    report["control"] = control
    mine(rpc, destination=funding["scriptPubKey"])
    for _ in range(100):
        mine(rpc)
    rpc.syncwithvalidationinterfacequeue()
    print("Matured private wallet funding at", rpc.getblockcount(), flush=True)
    tip = rpc.getbestblockhash()
    verified = rpc.verifylip007destination(scope, tip, miner_witness, reward, "reward")
    require(verified["program"] == reward, "Reward destination verification failed")
    draft = rpc.walletcreatefundedlip005psbt(scope, tip, witness, owner, amount, DEPOSIT_FEE)
    txid, _ = review(rpc, draft, scope, tip, owner, amount, 0, DEPOSIT_FEE)
    signed = rpc.walletprocesspsbt(draft["psbt"], True, "ALL")
    require(signed["complete"], "Incomplete deposit signatures")
    raw = rpc.finalizepsbt(signed["psbt"])["hex"]
    require(rpc.testmempoolaccept([raw])[0]["allowed"], "Deposit not accepted")
    require(rpc.sendrawtransaction(raw) == txid, "Deposit txid mismatch")
    b = mine(rpc)
    require(b.vtx[1].hash == txid, "Deposit not mined")
    reg = registration(rpc, scope)
    require(reg["vaultbalance"] == amount and reg["outpoint"] == {"txid":txid,"vout":0}, reg)
    report.update(deposit_txid=txid, deposit_height=reg["height"], owner=owner, reward=reward,
                  recipient_script=payout["scriptPubKey"], vault_after_deposit=reg["vaultbalance"])
    print("Deposit confirmed", reg["height"], txid, flush=True)
    for _ in range(22):
        mine(rpc)
    tips = side(rpc, scope, control)
    require(rpc.gettxout(txid, 0)["confirmations"] == 23, "Wrong early confirmation count")
    report["at_23"] = check_balance(rpc, scope, tips, owner, pending=amount)
    mine(rpc)
    tips = side(rpc, scope, control)
    require(rpc.gettxout(txid, 0)["confirmations"] == 24, "Wrong mature confirmation count")
    report["at_24"] = check_balance(rpc, scope, tips, owner, spendable=amount)
    print("Confirmed 23 pending, 24 spendable", amount, flush=True)
    save(out, report)

    ref = rpc.getblockcount()
    dest = bytes.fromhex(payout["scriptPubKey"])
    args = {"type":"request", "destination":dest.hex(), "net":NET, "share":SHARE}
    regbytes = bytes.fromhex(scope["registration"])
    terms = struct.pack("<32sQIB", bytes.fromhex(owner), 0, ref, len(dest)) + dest + struct.pack("<QQ", NET, SHARE)
    req = hash256(b"LIP5/request" + regbytes + terms)
    signed = rpc.signlip007transaction(scope, tips, witness, owner, 0, fee, args)
    require(signed["request"] == req.hex(), "Request mismatch")
    queued = rpc.submitlip007transaction(scope, tips, signed["hex"])
    require(queued["status"] == "queued", queued)
    tips = confirm_fee(rpc, report, signed, tips)
    save(out, report)
    proposal = CScript([OP_RETURN, b"LIP5\x01\x05" + regbytes + b"\x01" + req + terms + struct.pack("<QQ", NET, SHARE)])
    first = mine(rpc, script=proposal)
    bundle = hash256(b"LIP5/bundle" + regbytes + bytes.fromhex(first.hash)[::-1] + struct.pack("<I", 1))
    bid = bundle.hex()
    state = rpc.getlip005bundle(scope["registration"], bid, first.hash)
    require(state["score"] == 0 and state["payout"] == NET and state["fee"] == SHARE, state)
    report.update(reference=ref, proposal_height=ref+1, request=req.hex(), bundle=bid, proposal_hash=first.hash,
                  sidechain_txid=signed["txid"], scores=[])
    print("Signed withdrawal, reserved", RESERVATION, "bundle", bid, "at", ref+1, flush=True)
    save(out, report)


def vote(rpc, out, report):
    scope = report["scope"]
    reg, bid = scope["registration"], report["bundle"]
    support = CScript([OP_RETURN, b"LIP5\x01\x06" + bytes.fromhex(reg) + b"\x01" + bytes.fromhex(bid)])
    height = report["proposal_height"]
    tip = rpc.getbestblockhash()
    initial = rpc.getlip005bundle(reg, bid, tip)
    check_vote(initial, height, rpc.getblockcount() - height)
    require(rpc.getblockhash(height) == report["proposal_hash"], "Bundle parent changed")
    for score in range(initial["score"] + 1, THRESHOLD + 1):
        block = mine(rpc, script=support)
        require(block.hashPrevBlock == int(tip, 16), "Unexpected parent during vote")
        tip = block.hash
        if score in VOTE_CHECKPOINTS:
            stage = rpc.getlip005bundle(reg, bid, tip)
            require(rpc.getblockcount() == height + score, stage)
            authorized = check_vote(stage, height, score)
            require(registration(rpc, scope)["authorized"] == (bid if authorized else None), "Authorization mismatch")
            report["scores"].append({"height": height + score, "score":score, "authorized":authorized})
            print("Block", height + score, "score", score, "authorized", authorized, flush=True)
            save(out, report)
    decision = rpc.getlip005bundle(reg, bid, tip)
    check_vote(decision, height, THRESHOLD)
    report["approved"] = {"height": height + THRESHOLD, "block":tip, "score":decision["score"]}
    save(out, report)


def verify_settlement(rpc, report):
    from test_framework.lip007 import check_owned_payout
    scope, owner = report["scope"], report["owner"]
    info = rpc.getlip007info(scope)
    require(info["state"] == "active" and info["eligible"] and not info["syncing"], info)
    require(info["litecoinlag"] == 0 and info["tips"]["litecoin"] == report["payment"]["block"], info)
    req = rpc.getlip007request(scope, info["tips"], report["request"])
    require(req["phase"] == req["projected"]["phase"] == "paid" and req["reserved"] == 0, req)
    reg = registration(rpc, scope)
    fee = report["sidechain_transaction_fee"]
    change = {"txid": report["payment"]["txid"], "vout": 1} if fee else None
    require((reg["state"], reg["vaultbalance"], reg["outpoint"], reg["authorized"], reg["pending"]) ==
            ("active", fee, change, None, []), reg)
    if fee:
        backing = rpc.gettxout(change["txid"], 1)
        require(backing["value"] * COIN == fee, "Unexpected remaining vault backing")
    vault_txid = report["deposit_txid"]
    require(rpc.gettxout(vault_txid, 0) is None, "Spent vault output still available")
    txid = report["payment"]["txid"]
    output = rpc.gettxout(txid, 0)
    require(output["value"] * COIN == NET and output["scriptPubKey"]["hex"] == report["recipient_script"], output)
    check_owned_payout(rpc, report["payment"]["address"], txid, NET, 1)
    account = check_balance(rpc, scope, info["tips"], owner)
    require(account["nextsequence"] == 1, account)
    miner = check_balance(rpc, scope, info["tips"], report["reward"], spendable=fee)
    check_balance(rpc, scope, info["tips"], report["control"])
    require(miner["spendable"] == reg["vaultbalance"], "Backing mismatch after payout")
    wallet_balance = rpc.getbalance() * COIN
    require(wallet_balance == 50 * COIN - DEPOSIT_FEE - report["deposit_amount"] + NET, wallet_balance)
    return {"tip": info, "request_phase":req["phase"], "account":account, "miner":miner, "vault":reg["vaultbalance"], "vault_outpoint":change,
            "received_once": NET, "wallet_balance":int(wallet_balance), "vault_output_spent":True}


def settle(rpc, out, report):
    scope, owner, req = report["scope"], report["owner"], report["request"]
    reg, bid = scope["registration"], report["bundle"]
    decision = report["approved"]
    require(decision["height"] == report["proposal_height"] + THRESHOLD, decision)
    require(decision["block"] == rpc.getbestblockhash(), "Unexpected approval parent")
    info = rpc.getlip007info(scope)
    view = rpc.getlip007request(scope, info["tips"], req)
    require(view["projected"]["phase"] == "authorized", view)
    if view["phase"] != "authorized":
        tips = side(rpc, scope, report["control"])
    else:
        tips = info["tips"]
    require(rpc.getlip007request(scope, tips, req)["phase"] == "authorized", "Authorization not committed")
    check_balance(rpc, scope, tips, owner, reserved=RESERVATION)
    print("Sidechain committed authorization", tips["sidechain"], flush=True)
    payout = rpc.createlip005payout(reg, bid, tips["litecoin"])
    require(payout["fee"] == SHARE and payout["vaultbalanceafter"] == report["sidechain_transaction_fee"], payout)
    require(payout["vaultinput"] == {"txid":report["deposit_txid"], "vout":0}, payout)
    decoded = rpc.decoderawtransaction(payout["hex"])
    require(len(decoded["vout"]) == 1 + int(bool(report["sidechain_transaction_fee"])), decoded)
    recipient = decoded["vout"][0]
    require(recipient["value"] * COIN == NET and recipient["scriptPubKey"]["hex"] == report["recipient_script"], recipient)
    address = recipient["scriptPubKey"]["address"]
    require(rpc.getaddressinfo(address)["ismine"], "Destination not owned by the test wallet")
    paid = mine(rpc, payout={"id":reg, "bundle":bid})
    require(len(paid.vtx) == 2 and paid.vtx[1].hash == decoded["txid"], "Unexpected payout transaction")
    require(paid.vtx[0].vout[0].nValue == 50 * COIN + SHARE, "Incorrect payout miner fee")
    report["payment"] = {"height":rpc.getblockcount(), "block":paid.hash, "txid":decoded["txid"],
                         "address":address, "actual_miner_fee":paid.vtx[0].vout[0].nValue - 50 * COIN}
    require(report["payment"]["height"] == decision["height"] + 1, "Payout was not in first eligible block")
    save(out, report)
    print("Payout mined", report["payment"]["height"], decoded["txid"], flush=True)
    interim = {**tips, "litecoin":paid.hash}
    view = rpc.getlip007request(scope, interim, req)
    require(view["phase"] == "authorized" and view["projected"]["phase"] == "paid", view)
    check_balance(rpc, scope, interim, owner, reserved=RESERVATION)
    side(rpc, scope, report["control"])
    report["settled"] = verify_settlement(rpc, report)
    save(out, report)
    print("Wallet paid once, vault backing", report["settled"]["vault"],
          "miner spendable", report["settled"]["miner"]["spendable"], flush=True)

    # A one-block rollback must restore the exact prior treasury and reservation.
    rpc.invalidateblock(paid.hash)
    restored = registration(rpc, scope)
    require(restored["vaultbalance"] == report["deposit_amount"] and restored["authorized"] == bid, restored)
    require(restored["outpoint"] == payout["vaultinput"], restored)
    require(rpc.getlip007info(scope)["tips"] == tips, "Sidechain rollback mismatch")
    check_balance(rpc, scope, tips, owner, reserved=RESERVATION)
    require(rpc.getlip007request(scope, tips, req)["phase"] == "authorized", "Reservation not restored")
    check_balance(rpc, scope, tips, report["reward"], spendable=report["sidechain_transaction_fee"])
    rpc.reconsiderblock(paid.hash)
    require(verify_settlement(rpc, report) == report["settled"], "Settlement changed after reconnect")
    report["disconnect_reconnect"] = True
    save(out, report)
    print("Reconnected payout without duplicating the credit", flush=True)


def restart_check(rpc, out, report):
    require(verify_settlement(rpc, report) == report["settled"], "Restart changed the settled state")
    require(rpc.verifychain(4, 0), "Full Litecoin verification failed")
    report["restart"] = True
    report["verifychain"] = True
    save(out, report)
    print("PASS: persisted settlement and full chain verification", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True, help="Stopped vote directory with registration.json")
    parser.add_argument("--output", type=Path, required=True, help="Fresh directory for the private test and report")
    parser.add_argument("--sidechain-fee", type=int, default=0, help="LIP007 transaction fee in litoshis")
    opts = parser.parse_args()
    out = opts.output.resolve()
    report = initialize(opts.bindir, opts.source, out, opts.sidechain_fee)
    for stage in (fund, vote, settle, restart_check):
        with running(opts.bindir, out, report) as rpc:
            stage(rpc, out, report)


if __name__ == "__main__":
    main()
