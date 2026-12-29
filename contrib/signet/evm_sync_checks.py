"""Exchange full blocks between isolated Litecoin parents and private slot 8 EVM processes."""

import struct
from urllib.parse import urlsplit

from evm_issuance import PREMINE, PREMINE_RECIPIENT, issued, subsidy
from evm_recovery_checks import _job, _share
from rehearse_bip8 import require
from rehearse_peg import RESERVATION, initialize, registration, running
from test_framework.lip007 import HEADER
from test_framework.messages import hash256


def _parent_sync(rpc, peer, report, make_sibling):
    require(urlsplit(peer.rpc_url).port != urlsplit(rpc.rpc_url).port, "Expected separate RPC ports")
    start = peer.getblockcount()
    end = rpc.getblockcount()
    require(start < report["registration_proposal"]["height"] and
            peer.getbestblockhash() == rpc.getblockhash(start) and peer.getlip005info()["slots"][8] is None,
            "Expected a common slot 7 checkpoint before slot 8 registration")
    # Keep both nodes offline. The receiving daemon validates each complete
    # block and builds its own UTXO set, LIP005 index and undo history.
    sibling = None
    decision = report["registration_decision"]
    for height in range(start + 1, end + 1):
        block = rpc.getblockhash(height)
        result = peer.submitblock(rpc.getblock(block, 0))
        require(result is None, (height, block, result))
        if make_sibling and height == decision["height"]:
            # Pause before streaming the deposit so the peer can independently
            # mine a proof whose Litecoin reference is exactly the decision.
            peer.syncwithvalidationinterfacequeue()
            checkpoint = peer.getblockchaininfo()
            require(checkpoint["bestblockhash"] == decision["activation"] == block and
                    checkpoint["blocks"] == checkpoint["headers"] == height and
                    not checkpoint["initialblockdownload"], checkpoint)
            sibling = _share(peer, report, [], 0, report["proofs"][0]["time"] + 1)
    chain = peer.getblockchaininfo()
    require(chain["blocks"] == chain["headers"] == end and not chain["initialblockdownload"] and
            chain["bestblockhash"] == rpc.getbestblockhash(), chain)
    require(registration(peer, report["evm"]) == registration(rpc, report["evm"]) and
            peer.getlip007info(report["scope"]) == rpc.getlip007info(report["scope"]),
            "Independent Litecoin histories disagree")
    print("Second Litecoin node validated", end - start, "blocks from the common slot 7 checkpoint", flush=True)
    return {"first": start + 1, "last": end, "blocks": end - start, "tip": chain["bestblockhash"]}, sibling


def _invalid_fork(rpc, report, blocks):
    # Reusing the original signed transaction repeats an already consumed
    # account nonce. The new subtree has valid proof bytes but cannot execute.
    wires = [entry["wire"] for entry in blocks]
    raw = bytes.fromhex(wires[100])
    count, size = struct.unpack_from("<II", raw, HEADER.size)
    claim = raw[HEADER.size + 8:]
    require(count == 1 and len(claim) == size > 0, "Expected a single signed native claim")
    stamp = report["proofs"][-1]["time"] + 42
    invalid = _share(rpc, report, wires, 0, stamp, [claim.hex()])
    child = _share(rpc, report, wires + [invalid["wire"]], 1, stamp + 42)
    return [invalid, child]


def _identifier(block):
    return hash256(b"LIP7/id" + bytes.fromhex(block["wire"])[:HEADER.size]).hex()


def _check_archive(receiver, node, expected):
    saved = receiver(node, "export")["history"]
    require(saved == expected and len({_identifier(b) for b in saved["blocks"]}) == len(saved["blocks"]),
            "Synchronization lost or duplicated a proof")


def _check_unspent(state, height):
    require(state["eligible"] and state["evm_height"] == state["replayed"] == height and
            state["premine_balance_atoms"] == str(PREMINE) and state["premine_nonce"] == 0 and
            state["issued_atoms"] == str(issued(height)), state)


def _allocation_replay(path, peer, report, history, leader, reopen, activate, sibling):
    profile = report["profile"]
    require(profile["premine_recipient"] == PREMINE_RECIPIENT and
            "premine_spend" not in report, "Expected the configured allocation without a fixture transfer")
    require(sibling is not None and _identifier(sibling) != _identifier(history["blocks"][0]),
            "Missing independent first block")
    alternate = {**history, "blocks": [sibling]}
    with reopen(path, main_sequence=False) as fresh:
        require(fresh(peer, "profile") == profile, "Receiving EVM profile differs from the source")
        activate(peer, fresh, report)
        genesis = fresh(peer, "state")
        _check_unspent(genesis, 0)
        require(genesis["state_root"] == profile["genesis_state_root"] == report["activated"]["evm"]["state_root"] and
                genesis["lip007_id"] == history["genesis"] and genesis["committed"]["hash"] == history["activation"] and
                genesis["reward_queue"]["count"] == genesis["vault"] == genesis["spendable"] == 0, genesis)
        first = fresh(peer, "sync", history=alternate)
        _check_unspent(first, 1)
        require(first["lip007_id"] == _identifier(sibling) and first["committed"]["hash"] == history["activation"] and
                not first["receipts"] and first["vault"] == first["token_supply"] == 0 and
                first["reward_queue"]["total_atoms"] == str(subsidy(1)), first)
        require(fresh(peer, "sync", history=alternate) == first, "Duplicate proof changed allocation or subsidy")
    with reopen(path, main_sequence=False) as cold:
        activate(peer, cold, report)
        require(cold(peer, "state") == first, "First-block allocation changed on cold replay")
        switched = cold(peer, "sync", history=history)
        _check_unspent(switched, 102)
        require(switched == {**leader, "reverted_checkpoints": 1} and
                cold(peer, "sync", history=alternate) == leader, "Branch switch changed the allocation")
    print("Peer verified the genesis allocation and retained it across cold replay and branch replacement", flush=True)
    return {"recipient": profile["premine_recipient"], "genesis_root": genesis["state_root"],
            "first": first["lip007_id"], "restored": switched["lip007_id"], "issued_atoms": switched["issued_atoms"],
            "balance_atoms": switched["premine_balance_atoms"], "nonce": switched["premine_nonce"],
            "reverted": switched["reverted_checkpoints"], "cold_replay": True}


def _premine_replay(path, peer, report, history, leader, reopen, activate):
    # The only input on this path is the signed first block and its producer.
    spend = report["premine_spend"]
    spent = {**history, "blocks": [{"wire": spend["wire"], "producer": spend["miner"]}]}
    with reopen(path, main_sequence=False) as fresh:
        activate(peer, fresh, report)
        first = fresh(peer, "sync", history=spent)
        require(first["evm_height"] == first["replayed"] == first["premine_nonce"] == 1 and
                first["issued_atoms"] == spend["total_issued_atoms"] and first["premine_balance_atoms"] == "0" and
                first["state_root"] == spend["state_root"] and first["lip007_id"] == spend["id"] and
                first["fees"] == spend["fees"] and first["receipts"][0]["txid"] == spend["txid"] and
                first["vault"] == first["token_supply"] == 0, first)
        require(fresh(peer, "sync", history=spent) == first, "Premine transfer applied twice")
    with reopen(path, main_sequence=False) as cold:
        activate(peer, cold, report)
        require(cold(peer, "state") == first, "Premine transfer changed on restart")
        switched = cold(peer, "sync", history=history)
        require(switched == {**leader, "reverted_checkpoints": 1} and switched["premine_nonce"] == 0 and
                switched["premine_balance_atoms"] == spend["before_atoms"],
                "Replacing the spend branch failed to restore exactly one allocation")
        require(cold(peer, "sync", history=spent) == leader, "Old proof credited the premine again")
    print("Peer replayed the premine spend, restarted and switched back to the funded peg branch", flush=True)
    return {"spent": first["lip007_id"], "restored": switched["lip007_id"], "issued_atoms": switched["issued_atoms"],
            "balance_atoms": switched["premine_balance_atoms"], "reverted": switched["reverted_checkpoints"]}


def check_sync(opts, out, report, rpc, evm, reopen, activate):
    """Sync the funded h102 checkpoint and compare competing forks in both arrival orders."""
    other = out / "peer"
    peerinfo = initialize(opts.bindir, opts.source, other)
    config = other / "node" / "litecoin.conf"
    settings = config.read_text(encoding="ascii")
    old = f'mocktime={peerinfo["node_mocktime"]}'
    require(settings.splitlines().count(old) == 1, "Missing private peer clock")
    peerinfo["node_mocktime"] = report["node_mocktime"]
    config.write_text(settings.replace(old, f'mocktime={peerinfo["node_mocktime"]}'), encoding="ascii")
    path = other / "evm-blocks.json"
    local = out / "independent-evm.json"
    require(not path.exists() and not local.exists(), "Expected empty receiver histories")

    with running(opts.bindir, other, peerinfo) as peer:
        parent, first = _parent_sync(rpc, peer, report, make_sibling=opts.scenario == "sync")
        history = evm(rpc, "export")["history"]
        blocks = history["blocks"]
        require(set(history) == {"registration", "rules", "network", "genesis", "activation", "blocks"} and
                len(blocks) == 102 and all(set(b) == {"wire", "producer"} for b in blocks) and
                [b["wire"] for b in blocks] == [p["wire"] for p in report["proofs"]],
                "Expected only the scoped raw proof history and miner preimages")
        leader = evm(rpc, "state")
        require(leader["evm_height"] == 102 and leader["token_reserved"] == RESERVATION and
                leader["state_root"] == report["proposal"]["state_root"], leader)
        args = (other / "premine.json", peer, report, history, leader, reopen, activate)
        if opts.scenario == "fixture-sync":
            premine = _premine_replay(*args)
        else:
            premine = _allocation_replay(*args, first)
        _check_unspent(leader, 102)
        with reopen(path, main_sequence=False) as follower, reopen(local, main_sequence=False) as miner:
            activate(peer, follower, report)
            activate(rpc, miner, report)
            prefix = {**history, "blocks": blocks[:101]}
            partial = follower(peer, "sync", history=prefix)
            _check_unspent(partial, 101)
            require(partial == report["at_24"]["evm"] and partial["replayed"] == 101 and
                    partial["token_balance"] == RESERVATION and partial["token_reserved"] == 0, partial)
            _check_archive(follower, peer, prefix)
            for _ in range(2):
                require(follower(peer, "sync", history=history) == leader, "Duplicate sync changed state or rewards")
                _check_archive(follower, peer, history)
            print("Peer replayed the claim, reservation and duplicate history with identical fees and state", flush=True)

            bad = _invalid_fork(rpc, report, blocks)
            heavier = {**history, "blocks": blocks + bad}
            require(follower(peer, "sync", history=heavier) == leader, "Invalid EVM branch displaced its valid prefix")
            require(miner(rpc, "sync", history=history) == leader, "Independent miner failed to sync")
            valid = miner(rpc, "mine")
            _check_unspent(valid, 103)
            sibling = miner(rpc, "export")["history"]["blocks"][-1]
            require(valid["eligible"] and valid["evm_height"] == valid["replayed"] == 103 and
                    valid["lip007_id"] == _identifier(sibling) != _identifier(bad[0]) and not valid["receipts"] and
                    valid["token_supply"] == valid["token_reserved"] == RESERVATION and valid["spendable"] == 0, valid)
            # The proof RPC alone must prefer h104. Both EVM processes must
            # reject its h103 ancestor and agree on the valid h103 sibling.
            peer_history = {**history, "blocks": blocks + bad + [sibling]}
            local_history = {**history, "blocks": blocks + [sibling] + bad}
            job = _job(peer, report, [entry["wire"] for entry in peer_history["blocks"]])
            provisional = peer.testlip007evmwork(job)
            require(provisional["id"] == _identifier(bad[1]) and provisional["height"] == 104 and
                    int(provisional["chainwork"]) > int(valid["chainwork"]) and not provisional["deferred"], provisional)
            require(follower(peer, "sync", history={**history, "blocks": [sibling]}) == valid and
                    miner(rpc, "sync", history=heavier) == valid, "Fork arrival order changed the selected EVM branch")
            _check_archive(follower, peer, peer_history)
            _check_archive(miner, rpc, local_history)
            print("Both receivers selected the valid sibling despite the heavier invalid subtree", flush=True)

        with reopen(path, main_sequence=False) as fresh_peer, reopen(local, main_sequence=False) as fresh_local:
            activate(peer, fresh_peer, report)
            activate(rpc, fresh_local, report)
            replayed = fresh_peer(peer, "state")
            _check_unspent(replayed, 103)
            require(replayed == fresh_local(rpc, "state") == valid,
                    "Cold replay changed EVM fork choice, balances or fees")
            _check_archive(fresh_peer, peer, peer_history)
            _check_archive(fresh_local, rpc, local_history)
        require(evm(rpc, "state") == leader, "Receiver synchronization changed the source")
        require(peer.verifychain(4, 0) and rpc.verifychain(4, 0), "Litecoin verifychain failed")
        print("Cold restart reproduced the selected EVM state on both verified Litecoin histories", flush=True)

    return {"parent": parent, "premine": premine, "claim": partial["lip007_id"], "reservation": leader["lip007_id"],
            "provisional": provisional["id"], "selected": valid["lip007_id"], "state_root": valid["state_root"],
            "chainwork": valid["chainwork"], "retained": len(peer_history["blocks"]),
            "duplicate_sync": True, "cold_replay": True, "verifychain": True}
