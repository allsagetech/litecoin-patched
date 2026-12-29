"""Private Signet multi-owner vault, competing bundles and EVM internal value transfer."""

import hashlib
import struct

from evm_issuance import MATURITY, subsidy
from rehearse_bip8 import require
from rehearse_peg import RESERVATION, THRESHOLD, VOTING_WINDOW, address, mine, registration
from test_framework.messages import COIN, hash256
from test_framework.script import CScript, OP_RETURN


def _internal(rpc, evm, report):
    result = evm(rpc, "owners", step="internal")
    fees = result["fees"]
    charged = fees["gas_used"] * int(result["gas_price"])
    require(result["replayed"] == 103 and result["creation"] != result["call"] and
            result["miner"] == report["at_24"]["evm"]["producer"] and
            int(result["contract_atoms"]) == 6 and int(result["recipient_atoms"]) == 7 and
            int(result["owner_before_atoms"]) + subsidy(result["replayed"] - MATURITY) - int(result["owner_after_atoms"]) ==
            int(result["miner_after_atoms"]) - int(result["miner_before_atoms"]) ==
            int(fees["base_fee_atoms"]) + int(fees["priority_fee_atoms"]) ==
            int(fees["producer_credit_atoms"]) == int(fees["charged_atoms"]) == charged > 0, result)
    return result


def _terms(reg, owner, reference, index, dest, net, fee):
    body = (struct.pack("<32sQIB", owner, index, reference, len(dest)) + dest +
            struct.pack("<QQ", net, fee))
    return hash256(b"LIP5/request" + reg + body), body


def _bundle(rpc, reg, pair, amounts, script):
    payout, fee = (sum(column) for column in zip(*amounts))
    entries = b"".join(request + terms for request, terms in sorted(pair))
    expected = CScript([OP_RETURN, b"LIP5\x01\x05" + reg + b"\x02" + entries + struct.pack("<QQ", payout, fee)])
    require(script == expected.hex(), "LIP005 proposal differs from the signed owner terms")
    block = mine(rpc, script=expected)
    bundle = hash256(b"LIP5/bundle" + reg + bytes.fromhex(block.hash)[::-1] + struct.pack("<I", 1)).hex()
    state = rpc.getlip005bundle(reg.hex(), bundle, block.hash)
    require((state["score"], state["payout"], state["fee"], state["proposal"]) ==
            (0, payout, fee, script), state)
    return bundle


def check_owners(rpc, evm, report):
    """Begin at the first claim and settle both owners against a single treasury input."""
    scope = report["evm"]
    registration_id = scope["registration"]
    reg = bytes.fromhex(registration_id)
    before = registration(rpc, scope)
    ref = before["height"]
    require(not before["pending"] and before["authorized"] is None and before["vaultbalance"] == RESERVATION, before)
    window = rpc.getlip005info()["parameters"]["admissionwindow"]
    require(window == 8064, window)
    internal = _internal(rpc, evm, report)
    wallets = [address(rpc) for _ in range(4)]
    scripts = [row["scriptPubKey"] for row in wallets]
    require(len(set(scripts)) == 4, "Expected distinct payout scripts")
    state = evm(rpc, "owners", step="reserve", destinations=scripts)
    require(state["other"] == internal["miner"] != report["profile"]["owner"] and
            len(set(state["txids"])) == 6 and state["fees"]["balance_deltas_checked"] and
            int(state["fees"]["charged_atoms"]) == int(state["fees"]["producer_credit_atoms"]) > 0, state)
    owners = [bytes.fromhex(report["profile"]["program"]),
              hashlib.sha256(b"\x14" + bytes.fromhex(state["other"]) + b"\x75\x00").digest()]
    # Cancelled, shared, losing-only and winning-only. Nonces are per owner.
    amounts = [(40_000_000, 10_000), (200_000_000, 20_000), (50_000_000, 30_000), (100_000_000, 40_000)]
    entries = [_terms(reg, owners[i // 2], ref, i % 2, bytes.fromhex(scripts[i]), *amounts[i]) for i in range(4)]
    ids = [entry[0].hex() for entry in entries]
    require(sorted(state["offers"]) == sorted(ids[1:]), state)
    canceled, shared, lost, won = [sum(pair) for pair in amounts]
    change = RESERVATION - shared - won
    snapshots = {}

    def balances(label, row, height, a, b, *, authorized=None, paid=False):
        expected = (RESERVATION - 400_000_000 - a - (shared if paid else 0),
                    400_000_000 - b - (won if paid else 0), a, b, change if paid else RESERVATION)
        fields = ("liquid_a", "liquid_b", "reserved_a", "reserved_b", "supply")
        require(tuple(row[field] for field in fields) == expected and row["reference"] == height and
                row["other"] == state["other"] and row["authorized"] == authorized and
                row["replayed"] == 102 + len(snapshots) and (label == "signed" or not row["offers"]),
                (label, row, expected))
        snapshots[label] = row

    balances("signed", state, ref, canceled + shared, lost + won)
    # The rival starts one block later. Its zero score becomes impossible
    # to recover before the winner is authorized under the 75% rule.
    last_viable = VOTING_WINDOW - THRESHOLD
    winner = _bundle(rpc, reg, [entries[1], entries[3]], [amounts[1], amounts[3]], state["winner"])
    loser = _bundle(rpc, reg, [entries[1], entries[2]], [amounts[1], amounts[2]], state["loser"])
    tip = rpc.getbestblockhash()
    for request, expected in zip(ids, ([], [winner, loser], [loser], [winner])):
        observed = rpc.getlip005request(registration_id, request, tip)
        require(observed["bundles"] == expected and observed["status"] == ("covered" if expected else "unknown"),
                observed)
    for bundle in (loser, winner):
        vote = evm(rpc, "ballot", bundle=bundle)
        ack = CScript([OP_RETURN, b"LIP5\x01\x06" + reg + b"\x01" + bytes.fromhex(bundle)])
        require(vote["ack"] == ack.hex(), vote)

    for score in range(1, THRESHOLD + 1):
        block = mine(rpc, script=ack)
        height = ref + 2 + score
        if height in (ref + window - 1, ref + window):
            expired = height == ref + window
            balances("expired" if expired else "before_expiry", evm(rpc, "owners", step="advance"),
                     height, shared if expired else shared + canceled, lost + won)
        if score == last_viable:
            rival = rpc.getlip005bundle(registration_id, loser, block.hash)
            require(rival["score"] == 0 and rival["lastvote"] - height == THRESHOLD, rival)
            balances("before_failure", evm(rpc, "owners", step="advance"), height, shared, lost + won)
        if score == last_viable + 1:
            remaining = registration(rpc, scope)
            require(remaining["pending"] == [winner] and remaining["authorized"] is None, remaining)
            # Only the losing owner's exclusive request is released here.
            coverage = rpc.getlip005request(registration_id, ids[1], block.hash)
            require(coverage["status"] == "covered" and coverage["bundles"] == [winner], coverage)
            balances("failed", evm(rpc, "owners", step="advance"), height, shared, won)
        if score == THRESHOLD - 1:
            pending = rpc.getlip005bundle(registration_id, winner, block.hash)
            require(pending["score"] == score and pending["approvedheight"] is None, pending)
            balances("before_approval", evm(rpc, "owners", step="advance"), height, shared, won)
        if score % 10000 == 0:
            print("Multi-owner withdrawal votes", score, flush=True)
    approved = registration(rpc, scope)
    require(approved["authorized"] == winner and not approved["pending"] and
            approved["vaultbalance"] == RESERVATION and approved["outpoint"] == before["outpoint"], approved)
    balances("approved", evm(rpc, "owners", step="advance"), ref + 2 + THRESHOLD, shared, won, authorized=winner)

    payout = evm(rpc, "payout")
    template = rpc.createlip005payout(registration_id, winner, approved["bestblock"])
    fee = amounts[1][1] + amounts[3][1]
    require(template["hex"] == payout["tx"] and template["vaultinput"] == before["outpoint"] and
            template["vaultbalanceafter"] == change and template["fee"] == fee, template)
    paid = mine(rpc, payout={"id": registration_id, "bundle": winner})
    coinbase, tx = paid.vtx
    outputs = [(amounts[i][0], scripts[i]) for i in sorted((1, 3), key=lambda i: ids[i])]
    outputs.append((change, "b720" + registration_id + "7551"))
    require(tx.serialize().hex() == payout["tx"] and coinbase.vout[0].nValue == 50 * COIN + fee and
            [(o.nValue, o.scriptPubKey.hex()) for o in tx.vout] == outputs, "Wrong payouts, miner fee or change")
    after = registration(rpc, scope)
    require(after["outpoint"] == {"txid": tx.hash, "vout": 2} and after["vaultbalance"] == change and
            after["authorized"] is None and not after["pending"] and
            rpc.gettxout(before["outpoint"]["txid"], before["outpoint"]["vout"], False) is None, after)
    rpc.syncwithvalidationinterfacequeue()
    for i, wallet in enumerate(wallets):
        require(rpc.getreceivedbyaddress(wallet["address"], 1) * COIN == (amounts[i][0] if i in (1, 3) else 0),
                "Unexpected wallet credit")
    balances("paid", evm(rpc, "owners", step="advance"), ref + 3 + THRESHOLD, 0, 0, paid=True)
    return {"internal": internal, "history": snapshots, "requests": ids, "winner": winner, "loser": loser,
            "payment": tx.hash, "outputs": outputs, "fee": fee, "change": change}
