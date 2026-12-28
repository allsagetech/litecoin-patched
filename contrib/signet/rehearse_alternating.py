#!/usr/bin/env python3
"""Alternate native and merged mining on a stopped private slot 7 Signet copy."""
import argparse
from pathlib import Path
import struct

from rehearse_auxpow import enqueue, signed_transfer
from rehearse_peg import (
    COIN, CScript, CTxOut, DEPOSIT_FEE, HEADER, OP_RETURN, RULES, WALLET,
    add_witness_commitment, address, check_balance, create_block, hash256, initialize,
    mine, registration, require, review, running, save, solve,
)
from rehearse_reward import key_program
from test_framework.lip007 import check_dispatch, check_pool_block, check_pool_template, solve_aux

DEPOSIT = COIN
MINERS = ("native", "auxpow")
FIRST, LAST, MATURITY = 4, 123, 100
AMOUNTS = (50_000, 75_000)


def fund(rpc, r):
    scope = r["scope"]
    require(rpc.getlip007info(scope) == r["start"], "Changed snapshot")
    reg = registration(rpc, scope)
    require(reg["state"] == "active" and reg["vaultbalance"] == 0, "Expected clean registration")
    require(rpc.getlip005info()["parameters"]["rewardmaturity"] == 100, "Different maturity")
    rpc.createwallet(WALLET, False, False, "", False, True, True)
    funding = address(rpc)
    keys = {k:key_program(address(rpc)) for k in ("first", "second", "recipient", "native", "auxpow")}
    r["programs"] = {k:v[1] for k,v in keys.items()}
    require(len(set(r["programs"].values())) == 5, "Programs must be distinct")
    for k in ("native", "auxpow"):
        check = rpc.verifylip007destination(scope, rpc.getbestblockhash(), *keys[k], "reward")
        require(check["program"] == keys[k][1], "Invalid reward program")
    mine(rpc, destination=funding["scriptPubKey"])
    for _ in range(100):
        mine(rpc)
    rpc.syncwithvalidationinterfacequeue()
    tip = rpc.getbestblockhash()
    draft = rpc.walletcreatefundedlip005psbt(scope, tip, *keys["first"], DEPOSIT, DEPOSIT_FEE)
    txid, _ = review(rpc, draft, scope, tip, keys["first"][1], DEPOSIT, 0, DEPOSIT_FEE)
    signed = rpc.walletprocesspsbt(draft["psbt"], True, "ALL")
    require(signed["complete"], "Incomplete deposit")
    raw = rpc.finalizepsbt(signed["psbt"])["hex"]
    require(rpc.sendrawtransaction(raw) == txid, "Wrong deposit")
    require(mine(rpc).vtx[1].hash == txid, "Deposit missing")
    for _ in range(23):
        mine(rpc)
    require(rpc.gettxout(txid, 0)["confirmations"] == 24, "Deposit did not mature")
    r.update(deposit_txid=txid, vault_outpoint={"txid": txid, "vout": 0})
    return keys


def transactions(rpc, scope, tips, keys, height, mode):
    if height == 3:
        payments = [("first", 0, "second", DEPOSIT // 2, 0)]
    elif FIRST <= height <= LAST:
        # Each pair contains one block per mode, with disjoint fee ranges.
        index = (height - FIRST) // 2
        cycle = index % 5
        total = 8000 + 1000 * cycle + 10000 * mode
        part = 2000 + 100 * cycle
        seq = height - FIRST
        payments = [("first", seq + 1, "recipient", AMOUNTS[0], part),
                    ("second", seq, "recipient", AMOUNTS[1], total - part)]
    else:
        payments = []
    txs = []
    for sender, seq, receiver, value, fee in payments:
        tx = signed_transfer(rpc, scope, tips, keys[sender], seq, keys[receiver], value, fee)
        enqueue(rpc, scope, tips, tx)
        txs.append(tx)
    return txs


def check_body(body, txs):
    count, = struct.unpack_from("<I", body)
    require(count == len(txs), "Wrong transaction count")
    expected = {tx["hex"]: tx for tx in txs}
    pos, fees = 4, []
    for _ in range(count):
        size, = struct.unpack_from("<I", body, pos)
        raw = body[pos+4:pos+4+size]
        pos += 4 + size
        tx = expected.pop(raw.hex())
        fee = struct.unpack_from("<B32s33sQQH", raw)[4]
        require(tx["fee"] == fee, "Signed fee mismatch")
        fees.append(fee)
    require(not expected and pos == len(body), "Unexpected body content")
    return fees


def solve_parent(rpc, job, header, target):
    child = hash256(b"LIP7/id" + header)
    commitment = CScript([OP_RETURN, b"LIP7" + bytes.fromhex(job["scope"]["registration"]) + child])
    require(commitment.hex() == job["commitment"] and child.hex() == job["child"], "Wrong parent commitment")
    plan = {"tip":job["tips"]["litecoin"], "scripts":[], "payouts":[]}
    weight = 4 * len(CTxOut(0, commitment).serialize())
    t = rpc.getblocktemplate({"rules":RULES, "lip005":{**plan, "extraweight":weight}})
    check_pool_template(t, plan)
    require(not t["transactions"] and t["coinbasevalue"] == 50 * COIN, "Unexpected parent transaction or fee")
    block = create_block(tmpl=t, ntime=t["mintime"])
    cb = block.vtx[0]
    cb.vout[0].nValue = t["coinbasevalue"]
    cb.vout.append(CTxOut(0, commitment))
    add_witness_commitment(block)
    size = check_pool_block(t, block, [commitment], cb.vin[0].scriptSig, len(bytes.fromhex(job["body"])))
    check_dispatch(rpc, job, {"mode":"proposal", "data":block.serialize().hex(), "lip005":t["lip005"]})
    proof = solve_aux(block, min(target, int(t["target"], 16)))
    block.rehash()
    require(len(proof) == size and block.serialize().startswith(proof[:80]), "Wrong proof layout")
    return block, proof


def mine_child(rpc, r, info, height, mode, txs):
    scope, tips = r["scope"], info["tips"]
    programs = r["programs"]
    # Quote both modes at the same tips. Only submit the chosen solution.
    alt = rpc.getlip007job(scope, tips, 1-mode, programs[MINERS[1-mode]])
    job = rpc.getlip007job(scope, tips, mode, programs[MINERS[mode]])
    for key in ("target", "height", "parent", "reference", "body", "fees"):
        require(alt[key] == job[key], ("Mode-dependent job field", height, key))
    header, body = bytes.fromhex(job["header"]), bytes.fromhex(job["body"])
    fields = HEADER.unpack(header)
    fees = check_body(body, txs)
    require(job["algorithm"] == 1 and fields[1] == job["mode"] == mode and
            fields[2].hex() == scope["registration"] and fields[3] == job["height"] == height and
            fields[4].hex() == tips["sidechain"] and fields[5] == info["heights"]["litecoin"] and
            fields[6][::-1].hex() == tips["litecoin"] and fields[8].hex() == job["target"] and
            fields[9] == hash256(b"LIP7/tx" + body) and fields[10].hex() == programs[MINERS[mode]] and
            fields[11] == job["fees"] == sum(fees), ("Wrong header", height))
    proof = b""
    if mode:
        parent, proof = solve_parent(rpc, job, header, int.from_bytes(fields[8], "little"))
        solution = proof
    else:
        header = solve(header, 8, job["target"])
        solution = header[-8:]
    child = hash256(b"LIP7/id" + header).hex()
    result = rpc.submitlip007work(scope, job["jobid"], solution.hex())
    require(result["status"] == "accepted" and result["child"] == child, result)
    row = {"height":height, "mode":mode, "miner":MINERS[mode], "block":child, "header":header.hex(),
           "body":job["body"], "proof":proof.hex(), "target":job["target"], "timestamp":fields[7],
           "signed_fees":fees, "job_fee":job["fees"], "fee":fields[11]}
    if mode:
        require(rpc.submitblock(parent.serialize().hex()) is None and rpc.getbestblockhash() == parent.hash,
                "Merged parent did not connect")
        row.update(parent=parent.hash, parent_height=fields[5]+1)
    actual = rpc.getlip007info(scope)
    require(actual["tips"] == {"sidechain":child, "litecoin":row.get("parent", tips["litecoin"])} and
            actual["heights"]["sidechain"] == height and actual["litecoinlag"] == mode and
            actual["eligible"] and not actual["syncing"], actual)
    if height in (4, 5, 120, 121):
        res = rpc.submitlip007block(scope, header.hex() + job["body"] + proof.hex())
        require(res["status"] == "duplicate", res)
        row["retry"] = res["status"]
    return row, actual


def accounts(rpc, r, info):
    tips, scope = info["tips"], r["scope"]
    height = info["heights"]["sidechain"]
    state = {}
    for key, program in r["programs"].items():
        acc = rpc.getlip007account(scope, tips, program)
        require(acc["owner"] == program and acc["pending"] == acc["reserved"] == 0 and acc["queued"] is None, acc)
        state[key] = {k:acc[k] for k in ("spendable", "immature", "nextsequence")}
        if key in MINERS:
            rewards = [b for b in r["blocks"] if b["miner"] == key]
            mature = sum(b["fee"] for b in rewards if b["height"] + MATURITY <= height)
            locked = sum(b["fee"] for b in rewards) - mature
            require((acc["spendable"], acc["immature"], acc["nextsequence"]) == (mature, locked, 0),
                    ("Incorrect miner credit", height, key, acc, mature, locked))
        else:
            require(acc["immature"] == 0, "Unexpected third-party reward")
    reg = registration(rpc, scope)
    require(sum(v["spendable"] + v["immature"] for v in state.values()) == reg["vaultbalance"] == DEPOSIT and
            reg["outpoint"] == r["vault_outpoint"], "Vault mismatch")
    return state


def exercise(rpc, out, r):
    keys = fund(rpc, r)
    scope = r["scope"]
    info = rpc.getlip007info(scope)
    r["funded_tips"] = info["tips"]
    for name in MINERS:
        check_balance(rpc, scope, info["tips"], r["programs"][name])
    state = {}
    for h in range(2, LAST + MATURITY + 1):
        mode = 1 if h % 2 == 0 else 0
        txs = transactions(rpc, scope, info["tips"], keys, h, mode)
        row, info = mine_child(rpc, r, info, h, mode, txs)
        r["blocks"].append(row)
        before = state
        state = accounts(rpc, r, info)
        row["accounts"] = state
        if h == 2:
            require(state["first"]["spendable"] == DEPOSIT, "Missing deposit credit")
        elif h == 3:
            require(state["first"]["spendable"] == state["second"]["spendable"] == DEPOSIT // 2, "Split failed")
        elif h <= LAST:
            debits = [before[k]["spendable"] - state[k]["spendable"] - amount
                      for k, amount in zip(("first", "second"), AMOUNTS)]
            require(debits == [tx["fee"] for tx in txs] and sum(debits) == row["fee"], ("Wrong fee debit", h))
            require(state["recipient"]["spendable"] - before["recipient"]["spendable"] == sum(AMOUNTS),
                    "Transfer not fully credited")
            row["sender_fee_debits"] = debits
        if h in (2, 3, 4, 5, 60, 61, 103, 104, 105, 120, 121, 123, 181, 222, 223):
            print("Height", h, row["miner"], "fee", row["fee"], "spendable/immature",
                  [(name, state[name]["spendable"], state[name]["immature"]) for name in MINERS], flush=True)
            save(out, r)
    r["final"] = info
    require(info["litecoinlag"] == 0 and info["heights"]["sidechain"] == 223, info)
    r["summary"] = {}
    for key in MINERS:
        paying = [b for b in r["blocks"] if b["miner"] == key and b["fee"] > 0]
        debited = sum(sum(b["sender_fee_debits"]) for b in paying)
        credited = state[key]["spendable"]
        require(len(paying) == 60 and debited == credited and state[key]["immature"] == 0, key)
        # Sign only. Leave both spendable balances intact for the restart check.
        tx = signed_transfer(rpc, scope, info["tips"], keys[key], 0, keys["recipient"], credited, 0)
        r["summary"][key] = {"paying_blocks":len(paying), "transactions":sum(len(b["signed_fees"]) for b in paying),
                             "fees_debited":debited, "spendable":credited, "percent":100*credited//debited,
                             "signed_only":tx["txid"]}
    require(accounts(rpc, r, info) == state, "Signing changed balances")
    save(out, r)
    print("Fees verified", {k:v["spendable"] for k,v in r["summary"].items()}, flush=True)


def restart(rpc, out, r):
    info = rpc.getlip007info(r["scope"])
    require(info == r["final"] and accounts(rpc, r, info) == r["blocks"][-1]["accounts"], "Restart mismatch")
    for b in r["blocks"]:
        if b["mode"] == 1:
            require(rpc.getblockhash(b["parent_height"]) == b["parent"], "Parent missing from Signet")
    require(rpc.gettxout(r["deposit_txid"], 0)["value"] * COIN == DEPOSIT, "Backing missing")
    require(rpc.verifychain(4, 0), "Full Litecoin verification failed")
    r.update(restart=True, verifychain=True)
    save(out, r)
    print("PASS: both miner balances and all merged parents persisted. Full verification passed.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True, help="Stopped private Signet slot 7 registration")
    parser.add_argument("--output", type=Path, required=True, help="New offline test directory")
    args = parser.parse_args()
    out = args.output.resolve()
    base = initialize(args.bindir, args.source, out)
    r = {k:base[k] for k in ("scope", "start", "node_mocktime", "units", "deposit_fee")}
    r.update(deposit_amount=DEPOSIT, blocks=[])
    save(out, r)
    with running(args.bindir, out, r) as rpc:
        exercise(rpc, out, r)
    with running(args.bindir, out, r) as rpc:
        restart(rpc, out, r)


if __name__ == "__main__":
    main()
