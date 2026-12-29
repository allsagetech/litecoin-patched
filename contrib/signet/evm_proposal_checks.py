"""Exercise conditional LIP005 bundle admission on the disposable slot 8 rehearsal."""

import struct

from rehearse_bip8 import RULES, require
from rehearse_peg import NET, RESERVATION, SHARE, THRESHOLD, VOTING_WINDOW, check_voting_profile, mine, registration
from test_framework.blocktools import add_witness_commitment, create_block
from test_framework.messages import CTxOut, hash256
from test_framework.script import CScript, OP_RETURN
from test_framework.util import assert_raises_rpc_error


def _proposal(reg, owner, reference, destination):
    amounts = struct.pack("<QQ", NET, SHARE)
    terms = struct.pack("<32sQIB", owner, 0, reference, len(destination)) + destination + amounts
    request = hash256(b"LIP5/request" + reg + terms)
    script = CScript([OP_RETURN, b"LIP5\x01\x05" + reg + b"\x01" + request + terms + amounts])
    return request.hex(), script.hex()


def _bundle_id(reg, block, vout):
    return hash256(b"LIP5/bundle" + reg + bytes.fromhex(block.hash)[::-1] + struct.pack("<I", vout)).hex()


def _mine_replacement(rpc, tip, support, opposition, proposal):
    def request(scripts):
        return {"rules": RULES, "lip005": {"tip": tip, "scripts": scripts, "payouts": []}}

    # Neither abstention nor further support for the oldest proposal frees a slot.
    for scripts in ([proposal], [support.hex(), proposal]):
        assert_raises_rpc_error(-8, "Ignored", rpc.getblocktemplate, request(scripts))
    job = request([opposition, proposal])
    template = rpc.getblocktemplate(job)
    require(template["lip005"] == job["lip005"] and template["previousblockhash"] == tip, "Unexpected pool job")
    block = create_block(tmpl=template, ntime=template["mintime"], txlist=[tx["data"] for tx in template["transactions"]])
    coinbase = block.vtx[0]
    coinbase.vout[0].nValue = template["coinbasevalue"]
    for script in template["lip005"]["scripts"]:
        coinbase.vout.append(CTxOut(0, bytes.fromhex(script)))
    add_witness_commitment(block)
    block.solve()
    raw = block.serialize().hex()
    check = rpc.getblocktemplate({"mode": "proposal", "data": raw, "lip005": template["lip005"]})
    require(check is None, check)
    accepted = rpc.submitblock(raw)
    require(accepted is None and rpc.getbestblockhash() == block.hash, accepted)
    return block


def check_conditional_proposal(rpc, evm, report):
    """Start after the EVM claim. Fill eight slots, then replace exactly one by opposing it."""
    scope = report["evm"]
    registration_id = scope["registration"]
    reg = bytes.fromhex(registration_id)
    destination = bytes.fromhex(report["recipient_script"])
    start = registration(rpc, scope)
    params = rpc.getlip005info()["parameters"]
    check_voting_profile(params)
    require(params["maxpending"] == 8, params)
    require(not start["pending"] and start["authorized"] is None and start["vaultbalance"] == RESERVATION, start)

    # Parent-only proposals need no EVM reservations. These synthetic owners
    # are distinct from the owner making the actual withdrawal below.
    pending = []
    for i in range(8):
        owner = hash256(b"private Signet rival" + bytes([i]))
        _, script = _proposal(reg, owner, start["height"], destination)
        block = mine(rpc, script=bytes.fromhex(script))
        pending.append(_bundle_id(reg, block, 1))
    vote = b"LIP5\x01\x06" + reg
    support = CScript([OP_RETURN, vote + b"\x01" + bytes.fromhex(pending[0])])
    mine(rpc, script=support)  # The oldest proposal now has age eight and score one.
    boundary = VOTING_WINDOW - THRESHOLD
    for age in range(9, boundary + 1):
        mine(rpc)
        if age % 10000 == 0:
            print("Conditional proposal age", age, flush=True)

    full = registration(rpc, scope)
    tip, height = full["bestblock"], full["height"]
    require(full["pending"] == pending and full["authorized"] is None, full)
    oldest = rpc.getlip005bundle(registration_id, pending[0], tip)
    # The next block leaves one fewer vote than the threshold. Score
    # one keeps the oldest viable unless opposition reduces it to zero.
    require(oldest["score"] == 1 and height - oldest["heightproposed"] == boundary and
            oldest["lastvote"] - height == THRESHOLD, oldest)
    before = evm(rpc, "state")
    projection = before["projected"]
    require(before["evm_height"] == 101 and before["spendable"] == RESERVATION and
            projection["hash"] == tip and projection["admission"] == "conditional" and
            sorted(projection["pending_bundles"]) == sorted(pending), before)

    refusal = evm(rpc, "propose", payoutscript=destination.hex(), expected_error="no eligible proposal")
    require(refusal == {"error": "no eligible proposal"}, refusal)
    unchanged = evm(rpc, "state")
    require(all(unchanged[key] == before[key] for key in ("lip007_id", "state_root", "committed", "projected")) and
            registration(rpc, scope) == full, "Refused proposal mutated the EVM or Litecoin state")

    result = evm(rpc, "propose", payoutscript=destination.hex(), choice=2)
    request, proposal = _proposal(reg, bytes.fromhex(report["profile"]["program"]), height, destination)
    require(result["evm_height"] == 102 and result["token_reserved"] == RESERVATION and
            result["token_balance"] == 0 and result["receipts"][0]["success"] and result["proposal"] == proposal and
            result["ack"] == CScript([OP_RETURN, vote + b"\x02"]).hex(), result)
    block = _mine_replacement(rpc, tip, support, result["ack"], result["proposal"])
    replacement = _bundle_id(reg, block, 2)
    expected = pending[1:] + [replacement]
    current = registration(rpc, scope)
    require(current["pending"] == expected and current["authorized"] is None and
            current["vaultbalance"] == RESERVATION, current)
    coverage = rpc.getlip005request(registration_id, request, block.hash)
    require(coverage["status"] == "covered" and coverage["bundles"] == [replacement], coverage)
    events = rpc.getlip005events(registration_id, tip)["blocks"]
    require(len(events) == 1 and events[0]["events"] == [
        {"type": "failed", "bundle": pending[0]},
        {"type": "proposed", "bundle": replacement, "proposal": proposal, "vout": 2},
    ], events)
    after = evm(rpc, "state")
    projected = after["projected"]
    require(after["lip007_id"] == result["lip007_id"] and after["committed"] == result["committed"] and
            projected["hash"] == block.hash and projected["reserved"] == RESERVATION and
            sorted(projected["pending_bundles"]) == sorted(expected), after)
    return {"height": current["height"], "block": block.hash, "oldest_age": boundary, "oldest_score": 1,
            "abstention_rejected": True, "failed": pending[0], "admitted": replacement,
            "request": request, "pending": len(expected), "reserved": projected["reserved"]}
