"""Exercise authorization rollback, unused expiry and a new signed request on private Signet."""

import struct

from rehearse_bip8 import require
from rehearse_peg import NET, PAYOUT_WINDOW, RESERVATION, SHARE, THRESHOLD, VOTE_CHECKPOINTS
from rehearse_peg import address, check_vote, mine, registration
from test_framework.messages import COIN, hash256
from test_framework.script import CScript, OP_RETURN


def _vote(rpc, evm, report, offer, nonce, dest, net, share):
    reg = report["evm"]["registration"]
    scope = bytes.fromhex(reg)
    ref = rpc.getblockcount()
    owner = bytes.fromhex(report["profile"]["program"])
    terms = struct.pack("<32sQIB", owner, nonce, ref, len(dest)) + dest + struct.pack("<QQ", net, share)
    request = hash256(b"LIP5/request" + scope + terms)
    payload = b"LIP5\x01\x05" + scope + b"\x01" + request + terms + struct.pack("<QQ", net, share)
    require(offer["proposal"] == CScript([OP_RETURN, payload]).hex() and
            offer["token_reserved"] == RESERVATION and offer["token_balance"] == 0 and
            len(offer["receipts"]) == 1 and offer["receipts"][0]["success"], offer)
    fees = offer["fees"]
    require(int(fees["charged_atoms"]) > 0 and
            fees["charged_atoms"] == fees["producer_credit_atoms"] == fees["sender_debit_atoms"] and
            fees["foundation_subsidy_atoms"] == "0", fees)
    first = mine(rpc, script=bytes.fromhex(offer["proposal"]))
    bundle = hash256(b"LIP5/bundle" + scope + bytes.fromhex(first.hash)[::-1] + struct.pack("<I", 1)).hex()
    proposed = rpc.getlip005bundle(reg, bundle, first.hash)
    require(proposed["score"] == 0 and proposed["approvedheight"] is None and proposed["fee"] == share and
            proposed["payout"] == net and proposed["proposal"] == offer["proposal"], proposed)
    ack = bytes.fromhex(evm(rpc, "ballot", bundle=bundle)["ack"])
    for score in range(1, THRESHOLD + 1):
        block = mine(rpc, script=ack)
        if score in VOTE_CHECKPOINTS:
            voted = rpc.getlip005bundle(reg, bundle, block.hash)
            require(voted["height"] == ref + 1 + score, voted)
            check_vote(voted, ref + 1, score)
            print("Withdrawal nonce", nonce, "score", score, flush=True)
    approved = evm(rpc, "state")
    require(approved["projected"]["authorized"] == bundle and approved["reserved"] == RESERVATION and
            approved["state_root"] == offer["state_root"] and approved["fees"] == fees, approved)
    return {"nonce": nonce, "reference": ref, "request": request.hex(), "bundle": bundle, "height": voted["height"],
            "approval": block.hash, "txid": offer["receipts"][0]["txid"], "fees": fees}


def check_retry(rpc, evm, report):
    scope = report["evm"]
    reg = scope["registration"]
    original = report["proposal"]
    first = _vote(rpc, evm, report, original, 0, bytes.fromhex(report["recipient_script"]), NET, SHARE)
    rpc.invalidateblock(first["approval"])
    undone = rpc.getlip005bundle(reg, first["bundle"], rpc.getbestblockhash())
    pending = evm(rpc, "state")
    require(undone["score"] == THRESHOLD - 1 and undone["approvedheight"] is None and
            registration(rpc, scope)["authorized"] is None and pending["projected"]["authorized"] is None and
            pending["projected"]["reserved"] == RESERVATION and pending["fees"] == original["fees"] and
            pending["state_root"] == original["state_root"], pending)
    rpc.reconsiderblock(first["approval"])
    require(rpc.getbestblockhash() == first["approval"] and registration(rpc, scope)["authorized"] == first["bundle"],
            "Approval did not reconnect")
    # The expiry height is relative to approval, even across a disconnect.
    for _ in range(PAYOUT_WINDOW - 1):
        mine(rpc)
    require(registration(rpc, scope)["authorized"] == first["bundle"], "Lost the last payable block")
    mine(rpc)
    expiry = registration(rpc, scope)
    state = evm(rpc, "state")
    require(expiry["height"] == first["height"] + PAYOUT_WINDOW and expiry["authorized"] is None and
            expiry["vaultbalance"] == RESERVATION and state["reserved"] == RESERVATION and
            state["projected"]["reserved"] == 0 and state["projected"]["authorized"] is None, state)
    released = evm(rpc, "mine")
    require(released["evm_height"] == 103 and released["token_reserved"] == 0 and
            released["spendable"] == released["token_supply"] == RESERVATION and
            not released["receipts"] and released["fees"]["charged_atoms"] == "0", released)
    print("Approval rolled back and reconnected. Unused expiry released exactly one reservation", flush=True)

    # Change destination and fee allocation without changing the vault debit.
    destination = address(rpc)["scriptPubKey"]
    net, share = NET - 1000, SHARE + 1000
    retry = evm(rpc, "propose", payoutscript=destination, net=net, fee=share)
    second = _vote(rpc, evm, report, retry, 1, bytes.fromhex(destination), net, share)
    require(all(first[k] != second[k] for k in ("request", "txid", "bundle", "approval")), second)
    payout = evm(rpc, "payout")["tx"]
    template = rpc.createlip005payout(reg, second["bundle"], rpc.getbestblockhash())
    require(template["hex"] == payout and template["fee"] == share and template["vaultbalanceafter"] == 0, template)
    block = mine(rpc, payout={"id": reg, "bundle": second["bundle"]})
    require(len(block.vtx) == 2 and block.vtx[1].serialize().hex() == payout and
            len(block.vtx[1].vout) == 1 and block.vtx[1].vout[0].nValue == net and
            block.vtx[1].vout[0].scriptPubKey.hex() == destination and
            block.vtx[0].vout[0].nValue == 50 * COIN + share, "Retry payout or miner fee mismatch")
    settled = evm(rpc, "mine")
    require(settled["evm_height"] == 105 and settled["committed"]["phase"] == "active" and
            settled["vault"] == settled["token_supply"] == settled["reserved"] == settled["spendable"] == 0 and
            settled["authorized"] is None and not settled["receipts"], settled)
    return {"first": first, "undone_score": undone["score"], "expiry": expiry["height"], "second": second,
            "payment": block.vtx[1].hash, "net": net, "share": share, "settled": settled}
