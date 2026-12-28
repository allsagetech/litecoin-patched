#!/usr/bin/env python3
"""Exercise merged mining with two signed transfers on an offline private Signet copy."""
import argparse
from decimal import Decimal
from pathlib import Path
import struct

from rehearse_peg import (
    COIN, CScript, CTxOut, DEPOSIT_FEE, HEADER, OP_RETURN, RULES, WALLET,
    add_witness_commitment, address, check_balance, create_block, hash256, initialize,
    mine, registration, require, review, running, save, side,
)
from rehearse_reward import key_program
from test_framework.lip007 import check_dispatch, check_pool_block, check_pool_template, solve_aux
from test_framework.messages import MWEBBlock, from_hex

DEPOSIT = COIN
SPLIT = 40_000_000
TRANSFERS = [(1_000_000, 10_000), (2_000_000, 15_000)]
TOTAL = sum(fee for _, fee in TRANSFERS)
LTC_FEE = 4000


def original_state(bindir, source, out):
    base = initialize(bindir, source, out)
    r = {k: base[k] for k in ("scope", "start", "node_mocktime", "units", "deposit_fee")}
    r.update(deposit_amount=DEPOSIT, empty_pairs=[])
    save(out, r)
    return r


def signed_transfer(rpc, scope, tips, sender, seq, receiver, amount, fee):
    action = {"type": "transfer", "witnessscript": receiver[0], "program": receiver[1], "amount": amount}
    tx = rpc.signlip007transaction(scope, tips, sender[0], sender[1], seq, fee, action)
    require((tx["owner"], tx["sequence"], tx["fee"]) == (sender[1], seq, fee), "Unexpected transfer")
    return tx


def enqueue(rpc, scope, tips, tx):
    result = rpc.submitlip007transaction(scope, tips, tx["hex"])
    require(result["status"] == "queued" and result["txid"] == tx["txid"], result)


def fund(rpc, out, r):
    scope = r["scope"]
    require(rpc.getlip007info(scope) == r["start"], "Changed snapshot")
    reg = registration(rpc, scope)
    require(reg["state"] == "active" and reg["vaultbalance"] == 0, "Expected clean registration")
    require(rpc.getlip005info()["parameters"]["rewardmaturity"] == 100, "Different maturity")
    rpc.createwallet(WALLET, False, False, "", False, True, True)
    funding = address(rpc)
    keys = {k:key_program(address(rpc)) for k in ("first", "second", "recipient", "miner", "control")}
    r["programs"] = {k:v[1] for k,v in keys.items()}
    require(len(set(r["programs"].values())) == 5, "Programs must be distinct")
    for k in ("miner", "control"):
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
    tips = side(rpc, scope, r["programs"]["control"])
    check_balance(rpc, scope, tips, keys["first"][1], spendable=DEPOSIT)
    split = signed_transfer(rpc, scope, tips, keys["first"], 0, keys["second"], SPLIT, 0)
    enqueue(rpc, scope, tips, split)
    tips = side(rpc, scope, r["programs"]["control"], transaction=split)
    r["before"] = balances(rpc, r, before=True)
    r["split_txid"] = split["txid"]
    save(out, r)
    print("Confirmed 1 test LTC deposit and zero-fee split between two senders", flush=True)
    # Create an unrelated fee in the Litecoin parent using only the wallet's deposit change.
    change = rpc.gettxout(txid, 2)["value"]
    dest = address(rpc)
    tx = rpc.createrawtransaction([{"txid":txid, "vout":2}], {dest["address"]:change - Decimal(LTC_FEE)/COIN})
    signed_ltc = rpc.signrawtransactionwithwallet(tx)
    require(signed_ltc["complete"], "Incomplete Litecoin payment")
    r["parent_txid"] = rpc.sendrawtransaction(signed_ltc["hex"])
    r["parent_payout"] = address(rpc)["scriptPubKey"]
    txs = []
    for i, name in enumerate(("first", "second")):
        amount, fee = TRANSFERS[i]
        tx = signed_transfer(rpc, scope, tips, keys[name], 1-i, keys["recipient"], amount, fee)
        enqueue(rpc, scope, tips, tx)
        txs.append(tx)
    r["transfers"] = [dict(txid=t["txid"], sender=t["owner"], fee=t["fee"], amount=TRANSFERS[i][0])
                      for i,t in enumerate(txs)]
    save(out, r)
    return keys, txs


def balances(rpc, r, *, before=False, mature=False):
    scope = r["scope"]
    info = rpc.getlip007info(scope)
    require(info["eligible"] and not info["syncing"] and info["state"] == "active", info)
    p, tips = r["programs"], info["tips"]
    expected = {"first": DEPOSIT - SPLIT, "second": SPLIT, "recipient": 0, "control": 0, "miner": 0}
    if not before:
        for key, (amount, fee) in zip(("first", "second"), TRANSFERS):
            expected[key] -= amount + fee
            expected["recipient"] += amount
        expected["miner"] = TOTAL if mature else 0
    accounts = {}
    for name, value in expected.items():
        locked = TOTAL if name == "miner" and not before and not mature else 0
        acc = check_balance(rpc, scope, tips, p[name], spendable=value, immature=locked)
        require(acc["queued"] is None, "Unexpected queued transaction")
        accounts[name] = {k:acc[k] for k in ("owner", "spendable", "immature", "nextsequence")}
    reg = registration(rpc, scope)
    require(reg["outpoint"] == r["vault_outpoint"], "Treasury changed")
    require(sum(a["spendable"] + a["immature"] for a in accounts.values()) == reg["vaultbalance"] == DEPOSIT,
            "Vault does not back all balances")
    return {"tip":info, "accounts":accounts, "vault":reg["vaultbalance"]}


def merged_pair(rpc, r, txs=()):
    scope = r["scope"]
    info = rpc.getlip007info(scope)
    tips = info["tips"]
    miner = r["programs"]["miner" if txs else "control"]
    job = rpc.getlip007job(scope, tips, 1, miner)
    header, body = bytes.fromhex(job["header"]), bytes.fromhex(job["body"])
    fields = HEADER.unpack(header)
    child = hash256(b"LIP7/id" + header)
    reg = bytes.fromhex(scope["registration"])
    commitment = CScript([OP_RETURN, b"LIP7" + reg + child])
    require((job["algorithm"], job["mode"], fields[1]) == (1, 1, 1), "Expected AuxPoW")
    require(job["child"] == child.hex() and commitment.hex() == job["commitment"], "Wrong commitment")
    require(fields[2] == reg and fields[3] == info["heights"]["sidechain"] + 1 and
            fields[4].hex() == tips["sidechain"] and fields[5] == info["heights"]["litecoin"] and
            fields[6][::-1].hex() == tips["litecoin"] and fields[8].hex() == job["target"] and
            fields[9] == hash256(b"LIP7/tx" + body) and fields[10].hex() == miner, "Header mismatch")
    count, = struct.unpack_from("<I", body)
    require(count == len(txs), "Unexpected transaction count")
    raw, pos = [], 4
    for _ in range(count):
        size, = struct.unpack_from("<I", body, pos)
        raw.append(body[pos+4:pos+4+size])
        pos += 4 + size
    require(pos == len(body) and sorted(tx.hex() for tx in raw) == sorted(tx["hex"] for tx in txs),
            "Job did not contain exactly the submitted transfers")
    fees = [struct.unpack_from("<B32s33sQQH", tx)[4] for tx in raw]
    require(sorted(fees) == sorted(tx["fee"] for tx in txs), "Signed fees differ")
    require(sum(fees) == fields[11] == job["fees"] == (TOTAL if txs else 0), "Incorrect miner fee total")

    # Make a real Signet parent, with space for the AuxPoW output and the wallet's P2WPKH payout.
    plan = {"tip": tips["litecoin"], "scripts": [], "payouts": []}
    extra = len(CTxOut(0, commitment).serialize()) + (len(bytes.fromhex(r["parent_payout"])) - 1 if txs else 0)
    t = rpc.getblocktemplate({"rules":RULES, "lip005":{**plan, "extraweight":4 * extra}})
    check_pool_template(t, plan)
    expected_txs = [(r["parent_txid"], LTC_FEE)] if txs else []
    require([(v["txid"], v["fee"]) for v in t["transactions"]] == expected_txs, "Wrong parent transaction set")
    block = create_block(tmpl=t, ntime=t["mintime"], txlist=[v["data"] for v in t["transactions"]])
    if "mweb" in t:
        block.mweb_block = from_hex(MWEBBlock(), t["mweb"])
    cb = block.vtx[0]
    cb.vout[0].nValue = t["coinbasevalue"]
    if txs:
        cb.vout[0].scriptPubKey = CScript(bytes.fromhex(r["parent_payout"]))
    require(cb.vout[0].nValue == 50 * COIN + (LTC_FEE if txs else 0), "Litecoin fee mismatch")
    cb.vout.append(CTxOut(0, commitment))
    add_witness_commitment(block)
    size = check_pool_block(t, block, [commitment], cb.vin[0].scriptSig, len(body),
                            miner_outputs=[(cb.vout[0].nValue, cb.vout[0].scriptPubKey)])
    check_dispatch(rpc, job, {"mode":"proposal", "data":block.serialize().hex(), "lip005":t["lip005"]})
    side_target, parent_target = int.from_bytes(fields[8], "little"), int(t["target"], 16)
    proof = solve_aux(block, min(side_target, parent_target))
    block.rehash()
    require(len(proof) == size and proof[4:36] == fields[6], "Incorrect parent proof")
    parent = block.serialize().hex()
    require(parent.startswith(proof[:80].hex()), "Solved parent does not match proof")
    result = rpc.submitlip007work(scope, job["jobid"], proof.hex())
    require(result["status"] == "accepted" and result["child"] == job["child"], result)
    require(rpc.submitblock(parent) is None and rpc.getbestblockhash() == block.hash, "Parent did not connect")
    pair = rpc.getlip007info(scope)
    require(pair["tips"] == {"sidechain": job["child"], "litecoin": block.hash} and pair["litecoinlag"] == 1,
            "Merged tips do not match")
    record = {"height":fields[3], "child":job["child"], "parent_height":t["height"], "parent":block.hash,
              "mode":job["mode"], "fees":job["fees"], "miner":miner, "target":job["target"]}
    if txs:
        coinbase = rpc.getblock(block.hash, 2)["tx"][0]
        matches = [v for v in coinbase["vout"] if v["scriptPubKey"]["hex"].startswith(commitment[:38].hex())]
        require(len(matches) == 1 and matches[0]["value"] == 0 and
                matches[0]["scriptPubKey"]["hex"] == commitment.hex(), "Missing active-chain commitment")
        payout = coinbase["vout"][0]
        require(payout["scriptPubKey"]["hex"] == r["parent_payout"] and
                payout["value"] * COIN == 50 * COIN + LTC_FEE, "Wrong parent reward")
        record.update(header=header.hex(), body=body.hex(), proof=proof.hex(), commitment=commitment.hex(),
                      parent_target=t["target"], parent_coinbase=coinbase["txid"], parent_fee=LTC_FEE,
                      signed_fees=fees, job_fee=job["fees"], header_fee=fields[11], status=result["status"])
        r["at_inclusion"] = balances(rpc, r)
        retry = rpc.submitlip007work(scope, job["jobid"], proof.hex())
        require(retry["status"] == "duplicate" and balances(rpc, r) == r["at_inclusion"], "Repeat changed reward")
        record["resubmission"] = retry["status"]
    return record


def exercise(rpc, out, r):
    keys, txs = fund(rpc, out, r)
    r["merged"] = pair = merged_pair(rpc, r, txs)
    before, after = r["before"]["accounts"], r["at_inclusion"]["accounts"]
    debits = [before[k]["spendable"] - after[k]["spendable"] - amt
              for k,(amt,_) in zip(("first","second"), TRANSFERS)]
    require(debits == [fee for _,fee in TRANSFERS] and sum(debits) == after["miner"]["immature"], "Fee debits")
    r["sender_fee_debits"] = debits
    save(out, r)
    print("Accepted AuxPoW child", pair["height"], "and Signet parent", pair["parent_height"],
          "fees", debits, "reward", after["miner"]["immature"], "retry", pair["resubmission"], flush=True)
    for offset in range(1, 101):
        current = merged_pair(rpc, r)
        require(current["height"] == pair["height"] + offset, "Unexpected child height")
        r["empty_pairs"].append(current)
        if offset in (1, 50, 99, 100):
            state = balances(rpc, r, mature=(offset == 100))
            if offset == 99:
                r["before_maturity"] = state
            if offset == 100:
                r["at_maturity"] = state
            save(out, r)
            miner = state["accounts"]["miner"]
            print("AuxPoW height", current["height"], "immature", miner["immature"],
                  "spendable", miner["spendable"], "empty miner", state["accounts"]["control"]["spendable"], flush=True)
    # The last merged parent is one block ahead of its child's reference.
    tips = side(rpc, r["scope"], r["programs"]["control"])
    r["final"] = balances(rpc, r, mature=True)
    require(r["final"]["tip"]["litecoinlag"] == 0, "Did not catch up")
    credited = r["final"]["accounts"]["miner"]["spendable"] - before["miner"]["spendable"]
    require(credited == sum(debits) == pair["header_fee"], "Mature reward mismatch")
    r["credited_percent"] = 100 * credited // sum(debits)
    spend = signed_transfer(rpc, r["scope"], tips, keys["miner"], 0, keys["recipient"], credited, 0)
    r["signed_only"] = {"txid":spend["txid"], "amount":credited, "sender":spend["owner"]}
    require(balances(rpc, r, mature=True) == r["final"], "Unexpected wallet submission")
    save(out, r)
    print("Miner could sign for", credited, "litoshis. Kept reward unspent.", flush=True)


def verify(rpc, out, r):
    require(balances(rpc, r, mature=True) == r["final"], "Restart changed fee accounting")
    pair = r["merged"]
    require(rpc.getblockhash(pair["parent_height"]) == pair["parent"], "Parent disconnected")
    require(rpc.gettxout(pair["parent_coinbase"], 0)["value"] * COIN == 50 * COIN + LTC_FEE, "Coinbase")
    require(rpc.gettxout(r["deposit_txid"], 0)["value"] * COIN == DEPOSIT, "Vault missing")
    require(rpc.verifychain(4, 0), "Full verification failed")
    r.update(restart=True, verifychain=True)
    save(out, r)
    print("PASS: AuxPoW miner received 100 percent, restart and full chain verification passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True, help="Stopped private slot 7 vote snapshot")
    parser.add_argument("--output", type=Path, required=True, help="New directory for the offline run")
    opts = parser.parse_args()
    out = opts.output.resolve()
    r = original_state(opts.bindir, opts.source, out)
    with running(opts.bindir, out, r) as rpc:
        exercise(rpc, out, r)
    with running(opts.bindir, out, r) as rpc:
        verify(rpc, out, r)


if __name__ == "__main__":
    main()
