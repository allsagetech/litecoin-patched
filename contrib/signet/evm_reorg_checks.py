"""Private Signet branch changes affecting the slot 8 EVM registration and treasury."""

from rehearse_bip8 import require
from rehearse_peg import RESERVATION, address, mine, registration


def _restore_litecoin(rpc, disconnected, original_tip):
    rpc.reconsiderblock(disconnected)
    chain = rpc.getblockchaininfo()
    require(chain["bestblockhash"] == original_tip, chain)
    # Reconsideration can reconnect known blocks without moving best headers.
    if chain["headers"] < chain["blocks"]:
        mine(rpc)
        chain = rpc.getblockchaininfo()
    require(chain["headers"] == chain["blocks"] and not chain["initialblockdownload"], chain)
    return chain["bestblockhash"]


def _same_checkpoint(state, original, reverted):
    keys = ("lip007_id", "evm_height", "chainwork", "state_root", "committed", "receipts", "fees",
            "premine_nonce", "premine_balance_atoms", "issued_atoms", "reward_queue",
            "token_supply", "token_balance", "token_reserved", "unclaimed")
    require(state["eligible"] and state["replayed"] == original["evm_height"] and
            state["reverted_checkpoints"] == reverted and all(state[key] == original[key] for key in keys), state)


def _genesis(state, report, activation):
    require(state["eligible"] and state["evm_height"] == state["replayed"] == 0 and
            state["lip007_id"] == report["profile"]["genesis"] and state["chainwork"] == "0" and
            state["state_root"] == report["profile"]["genesis_state_root"] and state["premine_nonce"] == 0 and
            state["issued_atoms"] == state["premine_balance_atoms"] == report["activated"]["evm"]["issued_atoms"] and
            state["committed"]["hash"] == activation and state["committed"]["phase"] == "active" and
            state["vault"] == state["pending"] == state["reserved"] == state["spendable"] == 0, state)


def _deposit_fork(rpc, evm, report):
    scope, deposit = report["evm"], report["deposit"]
    txid, original = deposit["txid"], deposit["block"]
    raw = rpc.getrawtransaction(txid, False, original)
    require(raw == deposit["signed"] and rpc.gettxout(txid, 0, False)["confirmations"] == 24, deposit)
    # Leave the original branch one block ahead of the replacement at maturity.
    tip = mine(rpc).hash
    activation = registration(rpc, scope)["activation"]
    rpc.invalidateblock(original)
    parent = registration(rpc, scope)
    require(parent["height"] == deposit["height"] - 1 and parent["vaultbalance"] == 0 and
            parent["outpoint"] is None and rpc.gettxout(txid, 0, False) is None, parent)
    removed = evm(rpc, "state")
    _genesis(removed, report, activation)
    require(removed["reverted_checkpoints"] == 102 and removed["projected"]["hash"] == parent["bestblock"] and
            removed["projected"]["vault"] == 0, removed)

    # The funding coin survives. Change the coinbase so the identical signed
    # deposit lands in a different block at exactly its original height.
    require(rpc.sendrawtransaction(raw) == txid, "Signed deposit did not return to the mempool")
    other = mine(rpc, destination=report["recipient_script"])
    replacement = registration(rpc, scope)
    require(other.hash != original and replacement["height"] == deposit["height"] and
            replacement["outpoint"] == {"txid": txid, "vout": 0} and replacement["vaultbalance"] == RESERVATION and
            rpc.getrawtransaction(txid, False, other.hash) == raw, replacement)
    for _ in range(22):
        mine(rpc)
    require(rpc.gettxout(txid, 0, False)["confirmations"] == 23, "Expected 23 replacement confirmations")
    pending = evm(rpc, "mine")
    require(pending["evm_height"] == 1 and pending["lip007_id"] != report["at_23"]["evm"]["lip007_id"] and
            pending["committed"]["hash"] == rpc.getbestblockhash() and pending["pending"] == RESERVATION and
            pending["token_supply"] == pending["spendable"] == pending["reserved"] == 0, pending)
    mature = mine(rpc)
    require(rpc.gettxout(txid, 0, False)["confirmations"] == 24, "Expected 24 replacement confirmations")
    projected = evm(rpc, "state")
    require(projected["committed"] == pending["committed"] and projected["projected"]["hash"] == mature.hash and
            projected["projected"]["outstanding"] == RESERVATION and projected["spendable"] == 0, projected)
    claimed = evm(rpc, "mine")
    require(claimed["evm_height"] == 101 and claimed["lip007_id"] != report["at_24"]["evm"]["lip007_id"] and
            claimed["committed"]["hash"] == mature.hash and claimed["receipts"][0]["success"] and
            claimed["token_balance"] == claimed["token_supply"] == claimed["spendable"] == RESERVATION and
            claimed["token_reserved"] == claimed["unclaimed"] == claimed["pending"] == 0, claimed)

    current = _restore_litecoin(rpc, original, tip)
    restored = evm(rpc, "state")
    # Both EVM branches start at genesis. The higher replacement tip still
    # disconnects all 101 checkpoints on the branch being abandoned.
    _same_checkpoint(restored, report["proposal"], 101)
    require(rpc.getblockhash(deposit["height"]) == original and restored["projected"]["hash"] == current and
            restored["projected"]["reserved"] == restored["projected"]["vault"] == RESERVATION, restored)
    print("Reincluded the signed deposit, credited it once, then restored the original reservation", flush=True)
    return {"txid": txid, "original": original, "replacement": other.hash, "claimed": claimed["lip007_id"],
            "reverted": restored["reverted_checkpoints"], "restored": restored["lip007_id"]}


def _activation_fork(rpc, evm, report):
    scope = report["evm"]
    start = registration(rpc, scope)
    original = start["activation"]
    rpc.invalidateblock(original)
    voting = registration(rpc, scope)
    require(voting["state"] == "proposed" and voting["activation"] is None and
            voting["vote"]["action"] == "activate" and voting["vote"]["lastvote"] == voting["height"] + 1, voting)
    suspended = evm(rpc, "state")
    require(suspended["eligible"] is False and suspended["lip007_id"] is None and suspended["evm_height"] is None and
            all(suspended.get(k) is None for k in ("committed", "spendable", "token_supply", "reserved")), suspended)
    for cmd, params in (("mine", {}), ("propose", {"payoutscript": report["recipient_script"]})):
        error = "registration activation unavailable"
        refused = evm(rpc, cmd, expected_error=error, **params)
        require(refused["error"] == error and "proposal" not in refused and "archive" not in refused, refused)

    # Keep the same proposal and votes, changing only the final coinbase.
    alternate = mine(rpc, destination=report["recipient_script"])
    new = registration(rpc, scope)
    require(new["origin"] == start["origin"] and new["state"] == "active" and new["vote"] is None and
            new["activation"] == alternate.hash != original and new["height"] == voting["vote"]["lastvote"] and
            new["vaultbalance"] == 0 and new["outpoint"] is None, new)
    fresh = evm(rpc, "state")
    _genesis(fresh, report, alternate.hash)
    require(fresh["projected"]["hash"] == alternate.hash, fresh)
    first = evm(rpc, "mine")
    require(first["evm_height"] == 1 and first["chainwork"] == "2" and first["committed"]["hash"] == alternate.hash and
            first["lip007_id"] != report["at_23"]["evm"]["lip007_id"] and not first["receipts"] and
            first["issued_atoms"] == report["at_23"]["evm"]["issued_atoms"] and
            first["premine_balance_atoms"] == fresh["premine_balance_atoms"] and first["premine_nonce"] == 0 and
            first["token_supply"] == first["vault"] == first["reserved"] == 0, first)

    tip = _restore_litecoin(rpc, original, start["bestblock"])
    restored = evm(rpc, "state")
    _same_checkpoint(restored, report["proposal"], 1)
    require(registration(rpc, scope)["activation"] == original and restored["projected"]["hash"] == tip and
            restored["projected"]["reserved"] == RESERVATION, restored)
    print("Suspended on lost activation, selected a new decision and recovered the original EVM history", flush=True)
    return {"original": original, "replacement": alternate.hash, "replacement_first": first["lip007_id"],
            "restored": restored["lip007_id"], "reverted": restored["reverted_checkpoints"]}


def check_reorgs(rpc, evm, report):
    """Start with all credited LTC reserved at EVM height 102 and no parent bundle."""
    before = evm(rpc, "state")
    _same_checkpoint(before, report["proposal"], 0)
    parent = registration(rpc, report["evm"])
    require(before["evm_height"] == 102 and before["token_reserved"] == RESERVATION and
            before["spendable"] == 0 and not parent["pending"] and parent["authorized"] is None, before)
    other = address(rpc)["scriptPubKey"]
    require(other != report["recipient_script"], "Expected a different withdrawal destination")
    error = "withdrawal request failed"
    refusal = evm(rpc, "propose", payoutscript=other, expected_error=error)
    require(refusal["error"] == error and "proposal" not in refusal and "archive" not in refusal and
            evm(rpc, "state") == before and registration(rpc, report["evm"]) == parent, refusal)
    print("Rejected a repeated withdrawal without publishing an old offer or changing EVM state", flush=True)
    deposit = _deposit_fork(rpc, evm, report)
    activation = _activation_fork(rpc, evm, report)
    return {"repeat_refused": True, "deposit": deposit, "activation": activation}


def check_closure_rollback(rpc, evm, report):
    """Disconnect the final payment through slot reuse, then restore both histories."""
    scope, final = report["evm"], report["retirement"]
    payment, successor = final["payment"], {"registration": final["successor"]}
    new = registration(rpc, successor)
    require(new["state"] == "active" and new["vaultbalance"] == 0, new)
    txid = payment["txid"]
    raw = rpc.getrawtransaction(txid, False, payment["block"])
    rpc.invalidateblock(payment["block"])
    parent = registration(rpc, scope)
    require(parent["state"] == "retiring" and parent["authorized"] == final["bundle"] and
            parent["vaultbalance"] == RESERVATION and rpc.gettxout(txid, 0, False) is None, parent)
    undone = evm(rpc, "state")
    _same_checkpoint(undone, final["proposal"], 2)
    view = undone["projected"]
    require(undone["evm_height"] == 104 and undone["committed"]["phase"] == view["phase"] == "retiring" and
            view["hash"] == parent["bestblock"] and view["authorized"] == final["bundle"] and
            view["authorization_matched"] and view["reserved"] == undone["token_reserved"] == RESERVATION, undone)
    template = rpc.createlip005payout(scope["registration"], final["bundle"], parent["bestblock"])
    require(evm(rpc, "payout")["tx"] == template["hex"] == raw, "Retirement payout changed after rollback")

    tip = _restore_litecoin(rpc, payment["block"], new["bestblock"])
    restored = evm(rpc, "state")
    _same_checkpoint(restored, final["extended"], 0)
    occupant = registration(rpc, successor)
    require(occupant["activation"] == new["activation"] and occupant["state"] == "active" and
            occupant["vaultbalance"] == 0 and occupant["outpoint"] is None and rpc.gettxout(txid, 0, False) and
            restored["evm_height"] == 106 and restored["committed"]["phase"] == restored["projected"]["phase"] == "closed" and
            restored["projected"]["hash"] == tip and restored["token_supply"] == restored["reserved"] == 0, restored)
    print("Recreated the retirement payout and restored the closed EVM history and active successor", flush=True)
    return {"txid": txid, "reverted": undone["reverted_checkpoints"], "retiring": undone["lip007_id"],
            "restored": restored["lip007_id"], "successor": final["successor"], "parent": tip}
