#!/usr/bin/env python3
"""Spend and withdraw the 25,000-litoshi reward from a stopped private peg rehearsal."""
import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import shutil
import struct

from rehearse_peg import (
    CHALLENGE, COIN, CScript, OP_RETURN, THRESHOLD, WALLET, address, check_balance,
    hash256, mine, registration, require, running, save, side, vote,
)
from rehearse_peg import HEADER, CTxOut, RULES, add_witness_commitment, create_block
from test_framework.lip007 import check_dispatch, check_owned_payout, solve_aux


REWARD = 25000
SHARE = 1000
NET = REWARD - SHARE
SPEND_FEE = 2000


def aux_source(prev):
    job, start = prev["merged"], prev["final"]
    miner = prev["programs"]["miner"]
    require(prev["restart"] and prev["verifychain"] and job["mode"] == 1 and job["status"] == "accepted",
            "Expected a verified AuxPoW run")
    header = bytes.fromhex(job["header"])
    fields = HEADER.unpack(header)
    require(fields[1] == 1 and fields[10].hex() == miner == job["miner"] and
            hash256(b"LIP7/id" + header).hex() == job["child"], "AuxPoW fee block or miner mismatch")
    require(fields[11] == sum(prev["sender_fee_debits"]) == sum(job["signed_fees"]) == job["header_fee"] ==
            start["accounts"]["miner"]["spendable"] == prev["at_maturity"]["accounts"]["miner"]["spendable"] ==
            REWARD, "Unexpected AuxPoW reward")
    mature = prev["at_maturity"]["tip"]["heights"]["sidechain"]
    require(mature == job["height"] + 100 and prev["before_maturity"]["accounts"]["miner"]["immature"] == REWARD,
            "Maturity mismatch")
    require(start["vault"] == prev["deposit_amount"] == COIN, "Wrong original backing")
    others = {name: value for name, value in start["accounts"].items() if name != "miner"}
    require(sum(a["spendable"] for a in others.values()) == start["vault"] - REWARD, "Unbalanced accounts")
    # The test wallet also mined the Litecoin parent. Its own parent transaction fee came back in that coinbase.
    return {"mode": "auxpow", "start": start["tip"], "miner": miner, "control": prev["programs"]["control"],
            "fee_block": job["child"], "reward_height": job["height"], "mature_height": mature,
            "fee_parent": job["parent"], "fee_parent_height": job["parent_height"],
            "fee_commitment": job["commitment"], "parent_coinbase": job["parent_coinbase"],
            "parent_value": 50 * COIN + job["parent_fee"], "vault_input": prev["vault_outpoint"],
            "vault_before": start["vault"], "others": others,
            "prior_wallet": 100 * COIN - start["vault"] - prev["deposit_fee"]}


def native_source(prev):
    start, proof = prev["settled"], prev["fee_proof"]
    miner = prev["reward"]
    require(prev["restart"] and prev["verifychain"] and prev["disconnect_reconnect"], "Incomplete source test")
    require(proof["header_miner"] == start["miner"]["owner"] == miner, "Unexpected miner")
    require(proof["header_fee"] == proof["sender_fee_debit"] == start["miner"]["spendable"] ==
            proof["at_maturity"]["account"]["spendable"] == start["vault"] == REWARD, "Wrong fee or backing")
    require(start["vault_outpoint"] == {"txid": prev["payment"]["txid"], "vout": 1}, "Wrong source outpoint")
    return {"mode": "native", "start": start["tip"], "miner": miner, "control": prev["control"],
            "fee_block": proof["block"], "reward_height": proof["height"], "mature_height": proof["at_maturity"]["height"],
            "prior_request": prev["request"], "vault_input": start["vault_outpoint"], "prior_wallet": start["wallet_balance"],
            "vault_before": start["vault"], "others": {"depositor": start["account"],
            "control": {"owner": prev["control"], "spendable": 0, "nextsequence": 0}}}


def unchanged_accounts(rpc, r, tips):
    others = {}
    for name, expected in r["others"].items():
        account = check_balance(rpc, r["scope"], tips, expected["owner"], spendable=expected["spendable"])
        require(account["nextsequence"] == expected["nextsequence"] and account["queued"] is None, account)
        others[name] = {k:account[k] for k in ("owner", "spendable", "immature", "nextsequence")}
    require(sum(a["spendable"] for a in others.values()) == r["vault_before"] - REWARD, "Unrelated funds changed")
    if r["mode"] == "auxpow":
        require(rpc.getblockhash(r["fee_parent_height"]) == r["fee_parent"], "Original parent disconnected")
        parent = rpc.gettxout(r["parent_coinbase"], 0)
        require(parent["coinbase"] and parent["value"] * COIN == r["parent_value"], "Parent coinbase was spent")
    return others


def prepare(src, out):
    src = src.resolve()
    require(not out.exists() and src not in out.parents, "Choose an unused output directory outside the source")
    prev = json.loads((src / "report.json").read_text())
    source = aux_source(prev) if "merged" in prev else native_source(prev)
    srcdata = src / "node"
    config = (srcdata / "litecoin.conf").read_text()
    clock = prev["node_mocktime"]
    require(config.splitlines() == ["signet=1", "networkactive=0", "listen=0", "dnsseed=0",
            "discover=0", "listenonion=0", "disablewallet=0", f"mocktime={clock}", "assumevalid=0",
            "[signet]", "connect=0", "signetlegacy=1", "signetchallenge=" + CHALLENGE,
            "lip007registration=" + prev["scope"]["registration"]], "Expected isolated peg rehearsal")
    require((srcdata / "signet/debug.log").read_text().rstrip().endswith("Shutdown: done"), "Stop the source first")
    out.mkdir(parents=True, mode=0o700)
    data = out / "node"
    shutil.copytree(srcdata, data)
    # Only the native source has already mined a full withdrawal vote.
    new_clock = clock + (8800 if source["mode"] == "native" else 0)
    (data / "litecoin.conf").write_text(config.replace(f"mocktime={clock}", f"mocktime={new_clock}"), encoding="ascii")
    r = {**source, "scope": prev["scope"], "node_mocktime": new_clock, "units": "litoshis",
         "reward_amount": REWARD, "net": NET, "payout_fee": SHARE, "scores": [], "transfers": []}
    save(out, r)
    return r


def key_program(info):
    witness = "21" + info["pubkey"] + "ac"
    return witness, hashlib.sha256(bytes.fromhex(witness)).hexdigest()


def merge_action(rpc, r, tips, tx, proof):
    """Commit the signed spend to both chains with no new sidechain fees."""
    scope = r["scope"]
    job = rpc.getlip007job(scope, tips, 1, r["control"])
    raw = bytes.fromhex(tx["hex"])
    body = struct.pack("<II", 1, len(raw)) + raw
    header = bytes.fromhex(job["header"])
    fields = HEADER.unpack(header)
    child = hash256(b"LIP7/id" + header)
    commitment = CScript([OP_RETURN, b"LIP7" + bytes.fromhex(scope["registration"]) + child])
    require(fields[1] == job["mode"] == 1 and fields[10].hex() == r["control"], "Wrong AuxPoW job")
    require(job["body"] == body.hex() and fields[9] == hash256(b"LIP7/tx" + body), "Transaction mismatch")
    require(job["commitment"] == commitment.hex() and child.hex() == job["child"], "Wrong commitment")
    require(fields[6][::-1].hex() == tips["litecoin"] and fields[4].hex() == tips["sidechain"], "Stale tips")
    signed_fee = struct.unpack_from("<B32s33sQQH", raw)[4]
    require(fields[11] == job["fees"] == signed_fee == 0, "Unexpected fee")
    instructions = {"tip":tips["litecoin"], "scripts":[], "payouts":[],
                    "extraweight":4 * len(CTxOut(0, commitment).serialize())}
    t = rpc.getblocktemplate({"rules": RULES, "lip005": instructions})
    require(not t["transactions"] and t["previousblockhash"] == tips["litecoin"], "Unexpected Litecoin template")
    block = create_block(tmpl=t, ntime=t["mintime"])
    cb = block.vtx[0]
    cb.vout[0].nValue = t["coinbasevalue"]
    cb.vout.append(CTxOut(0, commitment))
    add_witness_commitment(block)
    check_dispatch(rpc, job, {"mode":"proposal", "data":block.serialize().hex(), "lip005":t["lip005"]})
    solution = solve_aux(block, min(int(t["target"], 16), int.from_bytes(fields[8], "little")))
    block.rehash()
    result = rpc.submitlip007work(scope, job["jobid"], solution.hex())
    require(result["status"] == "accepted" and result["child"] == job["child"], result)
    require(rpc.submitblock(block.serialize().hex()) is None and rpc.getbestblockhash() == block.hash,
            "Parent did not connect")
    info = rpc.getlip007info(scope)
    require(info["tips"] == {"sidechain":job["child"], "litecoin":block.hash}, info)
    proof.update(block=job["child"], height=fields[3], header=header.hex(), body=body.hex(), mode=1,
                 parent=block.hash, parent_height=t["height"], proof=solution.hex(), commitment=commitment.hex(),
                 transaction_count=1, signed_fee=signed_fee, job_fee=job["fees"], header_fee=fields[11])
    return info["tips"]


def confirm(rpc, r, tips, key, seq, action):
    witness, program = key
    scope = r["scope"]
    signed = rpc.signlip007transaction(scope, tips, witness, program, seq, 0, action)
    require((signed["owner"], signed["sequence"], signed["fee"]) == (program, seq, 0), "Incorrect signed terms")
    queued = rpc.submitlip007transaction(scope, tips, signed["hex"])
    require(queued["status"] == "queued", queued)
    proof = {}
    if r["mode"] == "auxpow":
        tips = merge_action(rpc, r, tips, signed, proof)
    else:
        tips = side(rpc, scope, r["control"], transaction=signed, proof=proof)
    require(proof["signed_fee"] == proof["job_fee"] == proof["header_fee"] == 0, "Unexpected additional fee")
    check_balance(rpc, scope, tips, r["control"])
    proof.update(sender=program, sequence=seq, txid=signed["txid"], action=action["type"])
    if action["type"] == "request":
        proof["request"] = signed["request"]
    return tips, proof


def spend_and_propose(rpc, out, r):
    scope, miner = r["scope"], r["miner"]
    require(rpc.listwallets() == [WALLET], "Expected the copied private test wallet")
    require(rpc.getlip007info(scope) == r["start"], "Source tips changed")
    require(rpc.getlip005info()["parameters"]["approvalscore"] == THRESHOLD, "Wrong vote threshold")
    tips = r["start"]["tips"]
    reg = registration(rpc, scope)
    src = r["vault_input"]
    require(reg["vaultbalance"] == r["vault_before"] and reg["outpoint"] == src, "Wrong vault")
    require(rpc.gettxout(src["txid"], src["vout"])["value"] * COIN == r["vault_before"], "Missing backing")
    rpc.syncwithvalidationinterfacequeue()
    require(rpc.getbalance() * COIN == r["prior_wallet"], ("Unexpected wallet funds", rpc.getbalance()))
    if r["mode"] == "auxpow":
        cb = rpc.getblock(r["fee_parent"], 2)["tx"][0]
        commitment = b"\x6a\x44LIP7" + bytes.fromhex(scope["registration"] + r["fee_block"])
        require(cb["txid"] == r["parent_coinbase"] and r["fee_commitment"] == commitment.hex() and
                sum(v["value"] == 0 and v["scriptPubKey"]["hex"] == commitment.hex() for v in cb["vout"]) == 1,
                "Reward not linked to the original parent")
    r["before"] = check_balance(rpc, scope, tips, miner, spendable=REWARD)
    require(r["before"]["nextsequence"] == 0, "Reward has already been used")
    unchanged_accounts(rpc, r, tips)
    # Locate the original fee recipient using public wallet data, then have the wallet sign.
    keys = [key_program(rpc.getaddressinfo(a)) for a in rpc.getaddressesbylabel("")]
    original, = [k for k in keys if k[1] == miner]
    peer = key_program(address(rpc))
    r["recipient"] = peer[1]
    require(peer[1] != miner and peer[1] not in {a["owner"] for a in r["others"].values()}, "Reused program")
    check_balance(rpc, scope, tips, peer[1])
    for sender, receiver in [(original, peer), (peer, original)]:
        action = {"type": "transfer", "witnessscript": receiver[0], "program": receiver[1], "amount": REWARD}
        tips, record = confirm(rpc, r, tips, sender, 0, action)
        debit = check_balance(rpc, scope, tips, sender[1])
        credit = check_balance(rpc, scope, tips, receiver[1], spendable=REWARD)
        require(debit["nextsequence"] == 1 and registration(rpc, scope)["outpoint"] == src, "Transfer state")
        unchanged_accounts(rpc, r, tips)
        record.update(receiver=receiver[1], amount=REWARD, debited_account=debit, credited_account=credit)
        r["transfers"].append(record)
        save(out, r)
        print("Confirmed transfer", len(r["transfers"]), REWARD, "at sidechain height", record["height"], flush=True)

    payout = address(rpc)
    dest = bytes.fromhex(payout["scriptPubKey"])
    require(payout["ismine"] and dest[:2] == b"\x00\x14", "Expected a fresh P2WPKH payout")
    r.update(destination=payout["address"], recipient_script=dest.hex())
    ref = rpc.getblockcount()
    regbytes = bytes.fromhex(scope["registration"])
    terms = struct.pack("<32sQIB", bytes.fromhex(miner), 1, ref, len(dest)) + dest + struct.pack("<QQ", NET, SHARE)
    req = hash256(b"LIP5/request" + regbytes + terms)
    action = {"type": "request", "destination": dest.hex(), "net": NET, "share": SHARE}
    tips, request = confirm(rpc, r, tips, original, 1, action)
    require(request["request"] == req.hex(), "Signed withdrawal mismatch")
    state = rpc.getlip007request(scope, tips, req.hex())
    require(state["terms"] == terms.hex() and state["reserved"] == REWARD, "Withdrawal terms or balance")
    held = check_balance(rpc, scope, tips, miner, reserved=REWARD)
    require(held["nextsequence"] == 2 and held["lastnonce"] == 1, "Wrong miner request nonce")
    r.update(withdrawal=request, request=req.hex(), reserved=held, reference=ref)
    save(out, r)
    proposal = CScript([OP_RETURN, b"LIP5\x01\x05" + regbytes + b"\x01" + req + terms + struct.pack("<QQ", NET, SHARE)])
    first = mine(rpc, script=proposal)
    bid = hash256(b"LIP5/bundle" + regbytes + bytes.fromhex(first.hash)[::-1] + struct.pack("<I", 1)).hex()
    bundle = rpc.getlip005bundle(scope["registration"], bid, first.hash)
    require(bundle["score"] == 0 and bundle["payout"] == NET and bundle["fee"] == SHARE, bundle)
    proposal_height = rpc.getblockheader(first.hash)["height"]
    require(proposal_height == ref + (2 if r["mode"] == "auxpow" else 1), "Unexpected proposal height")
    r.update(proposal_height=proposal_height, proposal_hash=first.hash, bundle=bid)
    save(out, r)
    print("Miner signed request and reserved", REWARD, "for", NET, "net plus", SHARE, "in block", proposal_height, flush=True)


def paid_state(rpc, r, confirmations=1):
    scope, txid = r["scope"], r["payment"]["txid"]
    info = rpc.getlip007info(scope)
    tips = info["tips"]
    require(info["eligible"] and info["state"] == "active" and not info["syncing"] and
            info["litecoinlag"] == 0 and tips["litecoin"] == rpc.getbestblockhash(), info)
    state = rpc.getlip007request(scope, tips, r["request"])
    require(state["phase"] == state["projected"]["phase"] == "paid" and state["reserved"] == 0, state)
    reg = registration(rpc, scope)
    remainder = r["vault_before"] - REWARD
    replacement = {"txid": txid, "vout": 1} if remainder else None
    require((reg["vaultbalance"], reg["outpoint"], reg["authorized"], reg["pending"]) ==
            (remainder, replacement, None, []), reg)
    if replacement:
        require(rpc.gettxout(txid, 1)["value"] * COIN == remainder, "Wrong remaining backing")
    vault = r["vault_input"]
    require(rpc.gettxout(vault["txid"], vault["vout"]) is None, "Backing still unspent")
    miner = check_balance(rpc, scope, tips, r["miner"])
    require(miner["nextsequence"] == 2 and miner["lastnonce"] == 1, miner)
    check_balance(rpc, scope, tips, r["recipient"])
    others = unchanged_accounts(rpc, r, tips)
    check_owned_payout(rpc, r["destination"], txid, NET, confirmations)
    utxo = rpc.gettxout(txid, 0)
    if confirmations == 1:
        require(utxo["value"] * COIN == NET and utxo["scriptPubKey"]["hex"] == r["recipient_script"], utxo)
    else:
        require(utxo is None, "Follow-up transaction did not spend payout")
    wallet = rpc.getbalance() * COIN
    require(wallet == r["prior_wallet"] + NET - (SPEND_FEE if confirmations > 1 else 0), wallet)
    return {"tip": info, "miner": miner, "others": others, "phase": state["phase"], "wallet_balance": int(wallet),
            "vault": reg["vaultbalance"], "vault_outpoint": reg["outpoint"], "received_once": NET}


def pay(rpc, out, r):
    scope, bid = r["scope"], r["bundle"]
    reg = scope["registration"]
    require(rpc.getbestblockhash() == r["approved"]["block"], "Approval parent changed")
    tips = rpc.getlip007info(scope)["tips"]
    view = rpc.getlip007request(scope, tips, r["request"])
    require(view["projected"]["phase"] == "authorized", view)
    if view["phase"] != "authorized":
        tips = side(rpc, scope, r["control"])
    require(rpc.getlip007request(scope, tips, r["request"])["phase"] == "authorized", "Authorization not committed")
    check_balance(rpc, scope, tips, r["miner"], reserved=REWARD)
    payout = rpc.createlip005payout(reg, bid, tips["litecoin"])
    remainder = r["vault_before"] - REWARD
    require(payout["fee"] == SHARE and payout["vaultbalanceafter"] == remainder, payout)
    src = r["vault_input"]
    require(payout["vaultinput"] == src, "Wrong treasury input")
    decoded = rpc.decoderawtransaction(payout["hex"])
    vin, = decoded["vin"]
    require(len(decoded["vout"]) == 1 + int(bool(remainder)), "Unexpected payout outputs")
    if remainder:
        require(decoded["vout"][1]["value"] * COIN == remainder, "Wrong treasury amount")
    vout = decoded["vout"][0]
    require((vin["txid"], vin["vout"]) == (src["txid"], src["vout"]), "Unexpected payout funding")
    require(vout["value"] * COIN == NET and vout["scriptPubKey"]["hex"] == r["recipient_script"], vout)
    block = mine(rpc, payout={"id": reg, "bundle": bid})
    require(len(block.vtx) == 2 and block.vtx[1].hash == decoded["txid"], "Payout differs from template")
    fee = block.vtx[0].vout[0].nValue - 50 * COIN
    require(fee == SHARE and rpc.getblockcount() == r["approved"]["height"] + 1, "Unexpected payout fee or height")
    r["payment"] = {"txid": decoded["txid"], "block": block.hash, "height": rpc.getblockcount(),
                    "actual_miner_fee": fee, "amount": int(vout["value"] * COIN),
                    "vin": {"txid": vin["txid"], "vout": vin["vout"]}, "outputs": len(decoded["vout"])}
    save(out, r)
    print("Paid", NET, "to the miner's test wallet at", rpc.getblockcount(), decoded["txid"], flush=True)
    side(rpc, scope, r["control"])
    r["settled"] = paid_state(rpc, r)
    save(out, r)
    rpc.invalidateblock(block.hash)
    restored = registration(rpc, scope)
    require(restored["vaultbalance"] == r["vault_before"] and restored["outpoint"] == src and
            restored["authorized"] == bid and rpc.getlip007info(scope)["tips"] == tips, "Rollback mismatch")
    check_balance(rpc, scope, tips, r["miner"], reserved=REWARD)
    require(rpc.getlip007request(scope, tips, r["request"])["phase"] == "authorized", "Reservation not restored")
    unchanged_accounts(rpc, r, tips)
    rpc.reconsiderblock(block.hash)
    require(paid_state(rpc, r) == r["settled"], "Duplicate or inconsistent payment after reconnect")
    r["disconnect_reconnect"] = True
    save(out, r)
    print("Restored and reconnected the miner payout once, remaining vault", remainder, flush=True)


def spend_payout(rpc, out, r):
    # Pay a fresh address in the same test wallet. No additional inputs or change.
    dst = address(rpc)
    src = {"txid": r["payment"]["txid"], "vout": 0}
    value = NET - SPEND_FEE
    unsigned = rpc.createrawtransaction([src], {dst["address"]: Decimal(value) / COIN})
    signed = rpc.signrawtransactionwithwallet(unsigned)
    require(signed["complete"], "Could not sign the Litecoin payout spend")
    tx = rpc.decoderawtransaction(signed["hex"])
    vin, = tx["vin"]
    vout, = tx["vout"]
    require((vin["txid"], vin["vout"]) == (src["txid"], src["vout"]), "An unrelated input funded the spend")
    require(vout["value"] * COIN == value and vout["scriptPubKey"]["hex"] == dst["scriptPubKey"], vout)
    result, = rpc.testmempoolaccept([signed["hex"]])
    require(result["allowed"], result)
    txid = rpc.sendrawtransaction(signed["hex"])
    require(txid == tx["txid"], "Incorrect spend txid")
    b = mine(rpc)
    require(len(b.vtx) == 2 and b.vtx[1].hash == txid, "Follow-up spend not mined")
    require(b.vtx[0].vout[0].nValue == 50 * COIN + SPEND_FEE, "Incorrect spend fee")
    r["spend"] = {"txid": txid, "input": src, "output": value, "address": dst["address"],
                  "fee": SPEND_FEE, "height": rpc.getblockcount(), "block": b.hash}
    save(out, r)
    side(rpc, r["scope"], r["control"])
    r["final"] = verify_spend(rpc, r)
    save(out, r)
    print("Confirmed spend of the single payout output", txid, "value", value, "fee", SPEND_FEE, flush=True)


def verify_spend(rpc, r):
    state = paid_state(rpc, r, 2)
    spend = r["spend"]
    require(state["tip"]["tips"]["litecoin"] == spend["block"], "Spend tip mismatch")
    utxo = rpc.gettxout(spend["txid"], 0)
    require(utxo["confirmations"] == 1 and utxo["value"] * COIN == spend["output"], "Spend missing")
    require(rpc.getreceivedbyaddress(spend["address"], 1) * COIN == spend["output"], "Wrong recipient")
    tx = rpc.gettransaction(spend["txid"])
    require(tx["confirmations"] == 1 and -tx["fee"] * COIN == SPEND_FEE, "Incorrect wallet spend")
    return state


def restart_check(rpc, out, r):
    require(verify_spend(rpc, r) == r["final"], "Restart changed paid balance or spend")
    r["restart"] = True
    save(out, r)
    print("Restart preserved both balances and the confirmed payout spend. Verifying all blocks.", flush=True)
    require(rpc.verifychain(4, 0), "Full Litecoin chain verification failed")
    r["verifychain"] = True
    save(out, r)
    print("PASS: reward transferred, returned, withdrawn and spent on private Signet", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True, help="Stopped native or AuxPoW test with a 25,000-litoshi reward")
    parser.add_argument("--output", type=Path, required=True, help="New directory for this offline test")
    args = parser.parse_args()
    out = args.output.resolve()
    r = prepare(args.source, out)
    with running(args.bindir, out, r) as rpc:
        spend_and_propose(rpc, out, r)
        vote(rpc, out, r)
    with running(args.bindir, out, r) as rpc:
        pay(rpc, out, r)
        spend_payout(rpc, out, r)
    with running(args.bindir, out, r) as rpc:
        restart_check(rpc, out, r)


if __name__ == "__main__":
    main()
