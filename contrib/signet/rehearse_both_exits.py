#!/usr/bin/env python3
"""Withdraw both matured fee balances from the stopped alternating private Signet run."""
import argparse
from decimal import Decimal
import json
from pathlib import Path
import shutil
import struct

from rehearse_peg import (
    CHALLENGE, COIN, CScript, OP_RETURN, THRESHOLD, WALLET, address, check_balance,
    hash256, mine, registration, require, running, save, side, vote,
)
from rehearse_reward import confirm, key_program
from test_framework.lip007 import check_owned_payout

MINERS = ("auxpow", "native")  # The previous child is native at height 223.
REWARDS = {"native":600000, "auxpow":1200000}
SHARE = 1000
SPEND_FEE = 2000
TOTAL = sum(REWARDS.values())
NET = TOTAL - len(MINERS) * SHARE
REMAINDER = COIN - TOTAL


def wallet(rpc, name):
    return rpc / ("wallet/" + name)


def prepare(src, out):
    src = src.resolve()
    require(not out.exists() and src not in out.parents, "Choose a fresh output outside the source")
    prev = json.loads((src / "report.json").read_text())
    require(prev["restart"] and prev["verifychain"] and prev["final"]["heights"]["sidechain"] == 223,
            "Expected the verified alternating test")
    scope = prev["scope"]
    start = prev["blocks"][-1]["accounts"]
    require(prev["deposit_amount"] == COIN and sum(a["spendable"] for a in start.values()) == COIN,
            "Original backing mismatch")
    miners = {}
    for k in MINERS:
        blocks = [b for b in prev["blocks"] if b["miner"] == k and b["fee"]]
        program = prev["programs"][k]
        require(len(blocks) == 60 and all(b["mode"] == int(k == "auxpow") and b["height"] + 100 <= 223 and
                bytes.fromhex(b["header"])[-48:-16].hex() == program for b in blocks), "Incorrect fee recipient")
        require(sum(sum(b["sender_fee_debits"]) for b in blocks) == prev["summary"][k]["fees_debited"] ==
                start[k]["spendable"] == REWARDS[k] and start[k]["immature"] == start[k]["nextsequence"] == 0,
                "Unexpected initial miner funds")
        miners[k] = {"program":program, "reward":REWARDS[k], "share":SHARE, "net":REWARDS[k]-SHARE,
                     "wallet":"exit-" + k, "fee_blocks":len(blocks)}
    others = {k:dict(a, owner=prev["programs"][k]) for k,a in start.items() if k not in MINERS}
    require(sum(v["spendable"] for v in others.values()) == REMAINDER, "Other balances do not match")
    data = src / "node"
    config = (data / "litecoin.conf").read_text()
    require(config.splitlines() == ["signet=1", "networkactive=0", "listen=0", "dnsseed=0",
            "discover=0", "listenonion=0", "disablewallet=0", "mocktime=" + str(prev["node_mocktime"]),
            "assumevalid=0", "[signet]", "connect=0", "signetlegacy=1", "signetchallenge=" + CHALLENGE,
            "lip007registration=" + scope["registration"]], "Expected the isolated Signet test")
    require((data / "signet/debug.log").read_text().rstrip().endswith("Shutdown: done"), "Stop the source first")
    out.mkdir(mode=0o700, parents=True)
    shutil.copytree(data, out / "node")
    r = {"scope":scope, "units":"litoshis", "start":prev["final"], "miners":miners, "others":others,
         "node_mocktime":prev["node_mocktime"], "source_wallet":50 * COIN - COIN - prev["deposit_fee"], "vault_input":prev["vault_outpoint"],
         "vault_before":COIN, "actions":[], "scores":[]}
    save(out, r)
    return r


def other_balances(rpc, r, tips):
    other = {}
    for key, expected in r["others"].items():
        a = check_balance(rpc, r["scope"], tips, expected["owner"], spendable=expected["spendable"])
        other[key] = {field:a[field] for field in expected}
        require(other[key] == expected and a["queued"] is None, "Unrelated account changed")
    check_balance(rpc, r["scope"], tips, r["control"])
    require(wallet(rpc, WALLET).getbalance() * COIN == r["source_wallet"], "Source wallet funds changed")
    return other


def before_payment(rpc, r, tips):
    reg = registration(rpc, r["scope"])
    require(reg["outpoint"] == r["vault_input"] and reg["vaultbalance"] == COIN, "Original vault changed")
    src = r["vault_input"]
    # A disconnected payout can still spend the restored treasury in the mempool.
    require(rpc.gettxout(src["txid"], src["vout"], False)["value"] * COIN == COIN, "Backing absent")
    other_balances(rpc, r, tips)
    for miner in r["miners"].values():
        m = check_balance(rpc, r["scope"], tips, miner["program"], reserved=miner["reward"])
        require((m["nextsequence"], m["lastnonce"]) == (2, 1), "Unexpected signed nonce")
        check_balance(rpc, r["scope"], tips, miner["peer"])
        req = rpc.getlip007request(r["scope"], tips, miner["request"])
        require(req["terms"] == miner["terms"] and req["reserved"] == miner["reward"], "Wrong reservation")
        require(wallet(rpc, miner["wallet"]).getbalance() == 0, "Unexpected funds before payout")


def submit_requests(rpc, out, r):
    scope = r["scope"]
    require(rpc.listwallets() == [WALLET] and rpc.getlip007info(scope) == r["start"], "Unexpected initial state")
    require(rpc.getlip005info()["parameters"]["approvalscore"] == THRESHOLD, "Wrong voting profile")
    source = wallet(rpc, WALLET)
    keys = [key_program(source.getaddressinfo(a)) for a in source.getaddressesbylabel("")]
    control = key_program(address(source))
    r["control"] = control[1]
    original, peer = {}, {}
    tips = r["start"]["tips"]
    for k in MINERS:
        m = r["miners"][k]
        original[k], = [key for key in keys if key[1] == m["program"]]
        account = check_balance(rpc, scope, tips, m["program"], spendable=m["reward"])
        require(account["nextsequence"] == 0 and account["queued"] is None, "Initial sequence mismatch")
        rpc.createwallet(m["wallet"], False, False, "", False, True, True)
        receiver = wallet(rpc, m["wallet"])
        require(receiver.getbalance() == 0, "Expected a new empty wallet")
        peer[k] = key_program(address(receiver))
        check_balance(rpc, scope, tips, peer[k][1])
        dst = address(receiver)
        require(dst["ismine"] and dst["scriptPubKey"].startswith("0014"), "Expected wallet P2WPKH payout")
        m.update(peer=peer[k][1], destination=dst["address"], script=dst["scriptPubKey"], before=account)
    require(len({r["control"], *[x["owner"] for x in r["others"].values()],
                 *[x[1] for x in original.values()], *[x[1] for x in peer.values()]}) == 8, "Overlapping accounts")
    require(len({m["destination"] for m in r["miners"].values()}) == 2, "Reused Litecoin address")
    other_balances(rpc, r, tips)

    for stage in ("send", "return", "withdraw"):
        for k in MINERS:
            m = r["miners"][k]
            if stage == "withdraw":
                ref = rpc.getblockcount()
                dest = bytes.fromhex(m["script"])
                terms = struct.pack("<32sQIB", bytes.fromhex(m["program"]), 1, ref, len(dest))
                terms += dest + struct.pack("<QQ", m["net"], SHARE)
                req = hash256(b"LIP5/request" + bytes.fromhex(scope["registration"]) + terms).hex()
                action = {"type":"request", "destination":dest.hex(), "net":m["net"], "share":SHARE}
                signer, sender, seq = source, original[k], 1
            else:
                signer, sender, recipient = source, original[k], peer[k]
                if stage == "return":
                    signer, sender, recipient = wallet(rpc, m["wallet"]), peer[k], original[k]
                seq = 0
                action = {"type":"transfer", "witnessscript":recipient[0], "program":recipient[1], "amount":m["reward"]}
            tips, record = confirm(signer, {"scope":scope, "control":r["control"], "mode":k}, tips, sender, seq, action)
            require(record["height"] == 224 + len(r["actions"]) and
                    bytes.fromhex(record["header"])[2] == int(k == "auxpow"), "Mode or height mismatch")
            record.update(miner=k, stage=stage, amount=m["reward"])
            if stage != "withdraw":
                record["debited"] = check_balance(rpc, scope, tips, sender[1])
                record["credited"] = check_balance(rpc, scope, tips, recipient[1], spendable=m["reward"])
            else:
                require(record["request"] == req, "Request ID mismatch")
                m.update(request=req, terms=terms.hex(), reference=ref)
                record["held"] = check_balance(rpc, scope, tips, sender[1], reserved=m["reward"])
            r["actions"].append(record)
            other_balances(rpc, r, tips)
            save(out, r)
            print(record["height"], k, stage, m["reward"], "fee", record["signed_fee"], flush=True)

    before_payment(rpc, r, tips)
    order = sorted(MINERS, key=lambda k:bytes.fromhex(r["miners"][k]["request"]))
    reg = bytes.fromhex(scope["registration"])
    entries = b"".join(bytes.fromhex(r["miners"][k]["request"] + r["miners"][k]["terms"]) for k in order)
    payload = b"LIP5\x01\x05" + reg + b"\x02" + entries + struct.pack("<QQ", NET, 2*SHARE)
    first = mine(rpc, script=CScript([OP_RETURN, payload]))
    bid = hash256(b"LIP5/bundle" + reg + bytes.fromhex(first.hash)[::-1] + struct.pack("<I", 1)).hex()
    bundle = rpc.getlip005bundle(scope["registration"], bid, first.hash)
    require(bundle["score"] == 0 and bundle["payout"] == NET and bundle["fee"] == 2*SHARE, bundle)
    r.update(bundle=bid, order=order, proposal_height=rpc.getblockcount(), proposal_hash=first.hash)
    save(out, r)
    print("Proposed both requests at", r["proposal_height"], "output order", order, flush=True)


def paid_state(rpc, r, spent=False):
    scope = r["scope"]
    txid = r["payment"]["txid"]
    info = rpc.getlip007info(scope)
    tips = info["tips"]
    require(info["state"] == "active" and info["eligible"] and not info["syncing"] and
            info["litecoinlag"] == 0 and tips["litecoin"] == rpc.getbestblockhash(), info)
    reg = registration(rpc, scope)
    replacement = {"txid":txid, "vout":2}
    require((reg["outpoint"], reg["vaultbalance"], reg["authorized"], reg["pending"]) ==
            (replacement, REMAINDER, None, []), reg)
    src = r["vault_input"]
    require(rpc.gettxout(src["txid"], src["vout"]) is None, "Original treasury was not spent")
    require(rpc.gettxout(txid, 2)["value"] * COIN == REMAINDER, "Missing residual treasury")
    rpc.syncwithvalidationinterfacequeue()
    others = other_balances(rpc, r, tips)
    require(sum(a["spendable"] for a in others.values()) == REMAINDER, "Unbacked sidechain funds")
    report = {"tip":info, "vault":reg["vaultbalance"], "outpoint":reg["outpoint"], "others":others, "miners":{}}
    for index, k in enumerate(r["order"]):
        m = r["miners"][k]
        dest = wallet(rpc, m["wallet"])
        req = rpc.getlip007request(scope, tips, m["request"])
        require(req["phase"] == req["projected"]["phase"] == "paid" and req["reserved"] == 0, req)
        account = check_balance(rpc, scope, tips, m["program"])
        require(account["nextsequence"] == 2 and account["lastnonce"] == 1, "Sequence changed")
        check_balance(rpc, scope, tips, m["peer"])
        check_owned_payout(dest, m["destination"], txid, m["net"], 2 if spent else 1)
        payment = rpc.gettxout(txid, index)
        if not spent:
            require(payment["value"] * COIN == m["net"] and payment["scriptPubKey"]["hex"] == m["script"],
                    "Payout destination or amount changed")
        else:
            require(payment is None, "Payout remains unspent")
            spend = r["spends"][k]
            tx = dest.gettransaction(spend["txid"])
            require(tx["confirmations"] == 1 and -tx["fee"] * COIN == SPEND_FEE, "Wrong Litecoin spend fee")
            received = rpc.gettxout(spend["txid"], 0)
            require(received["value"] * COIN == spend["value"] and received["confirmations"] == 1,
                    "Missing spend output")
            require(dest.getreceivedbyaddress(spend["address"], 1) * COIN == spend["value"], "Wrong change")
        amount = dest.getbalance() * COIN
        require(amount == m["net"] - (SPEND_FEE if spent else 0), ("Wrong wallet balance", k, amount))
        report["miners"][k] = {"phase":req["phase"], "account":account, "received_once":m["net"],
                               "wallet_balance":int(amount), "vout":index}
    return report


def pay(rpc, out, r):
    scope, bid = r["scope"], r["bundle"]
    reg = scope["registration"]
    require(rpc.getbestblockhash() == r["approved"]["block"], "Approval parent changed")
    tips = rpc.getlip007info(scope)["tips"]
    for m in r["miners"].values():
        req = rpc.getlip007request(scope, tips, m["request"])
        require(req["projected"]["phase"] == "authorized", req)
    tips = side(rpc, scope, r["control"])
    for m in r["miners"].values():
        require(rpc.getlip007request(scope, tips, m["request"])["phase"] == "authorized", "Not authorized")
    before_payment(rpc, r, tips)
    payout = rpc.createlip005payout(reg, bid, tips["litecoin"])
    require(payout["fee"] == 2*SHARE and payout["vaultbalanceafter"] == REMAINDER, payout)
    src = r["vault_input"]
    require(payout["vaultinput"] == src, "Treasury input mismatch")
    tx = rpc.decoderawtransaction(payout["hex"])
    vin, = tx["vin"]
    require((vin["txid"], vin["vout"]) == (src["txid"], src["vout"]), "Unexpected funding")
    require(len(tx["vout"]) == 3 and tx["vout"][2]["value"] * COIN == REMAINDER, "Wrong treasury change")
    outputs = {}
    for i, k in enumerate(r["order"]):
        v, m = tx["vout"][i], r["miners"][k]
        require(v["value"] * COIN == m["net"] and v["scriptPubKey"]["hex"] == m["script"], "Order or amount")
        outputs[k] = {"vout":i, "value":int(v["value"] * COIN), "script":v["scriptPubKey"]["hex"]}
    block = mine(rpc, payout={"id":reg, "bundle":bid})
    require(len(block.vtx) == 2 and block.vtx[1].hash == tx["txid"], "Wrong payout")
    fee = block.vtx[0].vout[0].nValue - 50 * COIN
    require(fee == 2*SHARE and rpc.getblockcount() == r["approved"]["height"] + 1, "Payout fee or height")
    r["payment"] = {"height":rpc.getblockcount(), "block":block.hash, "txid":tx["txid"], "input":src,
                    "fee":fee, "outputs":outputs, "treasury":REMAINDER, "hex":payout["hex"]}
    save(out, r)
    print("Confirmed both payouts", rpc.getblockcount(), tx["txid"], "fee", fee, flush=True)
    side(rpc, scope, r["control"])
    r["settled"] = paid_state(rpc, r)
    save(out, r)
    rpc.invalidateblock(block.hash)
    rpc.syncwithvalidationinterfacequeue()
    require(rpc.getlip007info(scope)["tips"] == tips and registration(rpc, scope)["authorized"] == bid,
            "Rollback did not restore authorization")
    before_payment(rpc, r, tips)
    r["rollback"] = {"vault":registration(rpc, scope)["vaultbalance"],
                     "payout_in_mempool":tx["txid"] in rpc.getrawmempool(),
                     "reservations":[rpc.getlip007request(scope, tips, m["request"])["reserved"] for m in r["miners"].values()]}
    rpc.reconsiderblock(block.hash)
    require(paid_state(rpc, r) == r["settled"], "Duplicate or changed payment on reconnect")
    r["disconnect_reconnect"] = True
    save(out, r)
    print("Reconnected once, restored both credits with", REMAINDER, "remaining in vault", flush=True)


def spend_payouts(rpc, out, r):
    r["spends"] = {}
    for index, k in enumerate(r["order"]):
        m = r["miners"][k]
        dest = wallet(rpc, m["wallet"])
        src = {"txid":r["payment"]["txid"], "vout":index}
        dst = address(dest)
        value = m["net"] - SPEND_FEE
        raw = rpc.createrawtransaction([src], {dst["address"]:Decimal(value)/COIN})
        signed = dest.signrawtransactionwithwallet(raw)
        require(signed["complete"], "Payout signing failed")
        tx = rpc.decoderawtransaction(signed["hex"])
        vin, = tx["vin"]
        vout, = tx["vout"]
        require((vin["txid"], vin["vout"]) == (src["txid"], src["vout"]), "Unrelated spend input")
        require(vout["value"] * COIN == value and vout["scriptPubKey"]["hex"] == dst["scriptPubKey"],
                "Wrong spend output")
        accepted, = rpc.testmempoolaccept([signed["hex"]])
        require(accepted["allowed"], accepted)
        txid = rpc.sendrawtransaction(signed["hex"])
        require(txid == tx["txid"], "Wrong spend txid")
        r["spends"][k] = {"txid":txid, "input":src, "value":value, "address":dst["address"],
                          "fee":SPEND_FEE, "hex":signed["hex"]}
        save(out, r)
    block = mine(rpc)
    require(len(block.vtx) == 3 and {tx.hash for tx in block.vtx[1:]} == {v["txid"] for v in r["spends"].values()},
            "Both Litecoin spends must confirm")
    require(block.vtx[0].vout[0].nValue == 50 * COIN + 2*SPEND_FEE, "Wrong spend fees")
    r.update(spend_block=block.hash, spend_height=rpc.getblockcount())
    save(out, r)
    side(rpc, r["scope"], r["control"])
    r["final"] = paid_state(rpc, r, spent=True)
    save(out, r)
    print("Confirmed independent single-input spends at", r["spend_height"],
          {k:v["value"] for k,v in r["spends"].items()}, flush=True)


def restart(rpc, out, r):
    require(paid_state(rpc, r, spent=True) == r["final"], "Restart changed balances")
    r["restart"] = True
    save(out, r)
    print("Restart preserved both payouts and spends. Running full verification.", flush=True)
    require(rpc.verifychain(4, 0), "Chain verification failed")
    r["verifychain"] = True
    save(out, r)
    print("PASS: both reward withdrawals, separate Litecoin spends and full verification", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True, help="Stopped alternating miner run")
    parser.add_argument("--output", type=Path, required=True, help="Fresh offline output directory")
    args = parser.parse_args()
    out = args.output.resolve()
    r = prepare(args.source, out)
    with running(args.bindir, out, r) as rpc:
        submit_requests(rpc, out, r)
        vote(rpc, out, r)
    with running(args.bindir, out, r) as rpc:
        pay(rpc, out, r)
        spend_payouts(rpc, out, r)
    with running(args.bindir, out, r) as rpc:
        restart(rpc, out, r)


if __name__ == "__main__":
    main()
