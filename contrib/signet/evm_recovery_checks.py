"""Clock, cached parent readiness and retained fork limits on the private slot 8 Signet."""

from contextlib import contextmanager
import json

from rehearse_bip8 import RULES, require
from rehearse_peg import RESERVATION, running, save
from test_framework.blocktools import add_witness_commitment, create_block
from test_framework.lip007 import HEADER
from test_framework.messages import CBlockHeader
from test_framework.util import assert_raises_rpc_error


def _job(rpc, report, wires):
    return {"registration": report["evm"]["registration"], "activation": report["registration_decision"]["activation"],
            "tip": rpc.getbestblockhash(), "genesis": report["profile"]["genesis"],
            "rules": report["profile"]["rules"], "blocks": wires}


def _share(rpc, report, wires, mode, stamp, transactions=()):
    profile = report["profile"]
    mine = {"mode": mode, "time": stamp, "miner": profile["program"], "transactions": list(transactions)}
    proof = rpc.testlip007evmwork({**_job(rpc, report, wires), "mine": mine})
    require(proof["mined"] == proof["id"] and not proof["deferred"], "Failed to extend proof history")
    return {"producer": profile["owner"], "wire": proof["block"]}


@contextmanager
def _clock(bindir, out, report, now):
    # Restart only the offline Litecoin process. Keep the LiteDrive driver,
    # active Litecoin hash, EVM wires and host clock unchanged.
    conf = out / "node/litecoin.conf"
    original = conf.read_text(encoding="ascii")
    old = f'mocktime={report["node_mocktime"]}'
    require(original.splitlines().count(old) == 1, "Missing private clock")
    conf.write_text(original.replace(old, f"mocktime={now}"), encoding="ascii")
    try:
        with running(bindir, out, report) as rpc:
            yield rpc
    finally:
        conf.write_text(original, encoding="ascii")


def _check_clock(bindir, out, report, archive, reopen, activate):
    proofs = report["proofs"]
    require(len(proofs) == 102 and proofs[-1]["mode"] == 1 and proofs[-2]["mode"] == 0, "Expected both miners")
    boundary = proofs[-1]["time"] - 7200
    wires = [p["wire"] for p in proofs]
    original = archive.read_bytes()
    tip = report["proposal"]["projected"]["hash"]
    results = []
    single = out / "single.json"
    only = []
    clamped = out / "clamped.json"
    saved = json.loads(original)
    clamped.write_text(json.dumps({**saved, "blocks": saved["blocks"][:101]}), encoding="utf8")
    with reopen(archive) as evm, reopen(single, main_sequence=False) as sibling, \
            reopen(clamped, main_sequence=False) as miner:
        for offset, height in ((-43, 100), (-1, 101), (0, 102), (-1, 101), (0, 102)):
            now = boundary + offset
            with _clock(bindir, out, report, now) as rpc:
                require(rpc.getbestblockhash() == tip, "Clock change moved the parent tip")
                if not results:
                    activate(rpc, evm, report)
                job = _job(rpc, report, wires)
                selected = rpc.testlip007evmwork(job)
                waiting = [p["id"] for p in proofs[height:]]
                require(selected["now"] == now and selected["deferred"] == waiting and
                        selected["height"] == height and selected["id"] == proofs[height - 1]["id"], selected)
                if not results:
                    # The AuxPoW child must wait with its native parent. A deferred
                    # parent is retained, but cannot itself be extended.
                    job["mine"] = {"mode": 0, "time": now, "miner": report["profile"]["program"],
                                   "transactions": [], "previous": waiting[0]}
                    assert_raises_rpc_error(-25, "Cannot mine on deferred", rpc.testlip007evmwork, job)
                state = evm(rpc, "state")
                require(state["eligible"] and state["evm_height"] == state["replayed"] == height and
                        state["lip007_id"] == selected["id"] and state["projected"]["hash"] == tip and
                        state["token_reserved"] == (RESERVATION if height == 102 else 0), state)
                if height > 100:
                    paid = report["at_24"]["evm"] if height == 101 else report["proposal"]
                    require(all(state[k] == paid[k] for k in ("fees", "receipts", "state_root", "spendable")),
                            "Reselected proof changed miner or vault balances")
                require(archive.read_bytes() == original, "Clock check replaced the saved wires")
                # One second before the normal spacing target, a shorter
                # interval is possible. Once that timestamp is used, mining
                # must wait without publishing or consuming another reward.
                if len(results) in (1, 2):
                    if offset == -1:
                        activate(rpc, miner, report)
                    made = miner(rpc, "mine")
                    kept = clamped.read_bytes()
                    wire = bytes.fromhex(json.loads(kept)["blocks"][-1]["wire"])
                    stamp = HEADER.unpack_from(wire)[7]
                    require(stamp == now + 7200 and made["evm_height"] == height + 1 and
                            made["mode"] == height % 2 and not made["receipts"], made)
                    miner(rpc, "mine", expected_error="no eligible mining timestamp")
                    require(kept == clamped.read_bytes() and miner(rpc, "state") == made,
                            "Waiting for clock advance changed the archive or miner rewards")
                    report.setdefault("mining_clock", []).append({"height": height + 1, "time": stamp,
                                                                  "now": now, "mode": made["mode"]})
                results.append({"now": now, "selected": height, "deferred": waiting})

                # Also cover an archive with no eligible non-genesis prefix.
                # Mint an independent first block on the first visit to the
                # boundary, then move the same process one second back and forward.
                if not only and offset == 0:
                    first = _share(rpc, report, [], 0, proofs[-1]["time"])
                    single.write_text(json.dumps({**json.loads(original), "blocks": [first]}), encoding="utf8")
                    activate(rpc, sibling, report)
                if only or offset == 0:
                    state = sibling(rpc, "state")
                    require(state["eligible"] and state["evm_height"] == int(offset == 0), state)
                    only.append(state["lip007_id"])
    require(len(only) == 3 and only[0] == only[2] != only[1] == report["profile"]["genesis"],
            "Entirely deferred archive failed to recover")
    report["single_proof"] = only
    report["clock_checks"] = results
    print("Same-tip deferred work, warm retry and clock rollback passed", flush=True)


def _check_readiness(rpc, evm, report, archive, reopen, activate):
    original = archive.read_bytes()
    before = evm(rpc, "state")
    tip = rpc.getbestblockhash()
    template = rpc.getblocktemplate({"rules": RULES})
    block = create_block(tmpl=template, ntime=template["mintime"], txlist=[t["data"] for t in template["transactions"]])
    block.vtx[0].vout[0].nValue = template["coinbasevalue"]
    add_witness_commitment(block)
    block.solve()
    rpc.submitheader(CBlockHeader(block).serialize().hex())
    chain = rpc.getblockchaininfo()
    require(chain["headers"] == chain["blocks"] + 1 and chain["bestblockhash"] == tip, chain)
    unavailable = {"eligible": False, "evm_height": None, "lip007_id": None}
    require(evm(rpc, "state") == unavailable, "Cached EVM published balances before Litecoin caught up")
    for cmd in ("mine", "deposit", "propose", "ballot", "payout"):
        rejected = evm(rpc, cmd, expected_error="Litecoin not synchronized")
        require(rejected == {**unavailable, "error": "Litecoin not synchronized"}, rejected)
    with reopen(archive) as cold:
        activate(rpc, cold, report)
        require(cold(rpc, "state") == unavailable, "Cold and warm readiness differ")
    require(rpc.submitblock(block.serialize().hex()) is None, "Litecoin catch-up failed")
    after = evm(rpc, "state")
    require(after["eligible"] and after["projected"]["hash"] == block.hash and
            all(after[k] == before[k] for k in ("committed", "state_root", "lip007_id", "fees", "receipts")) and
            original == archive.read_bytes(), "Catch-up did not restore the same reservation")
    report["readiness"] = {"held": tip, "headers": chain["headers"], "blocks": chain["blocks"],
                           "recovered": block.hash, "evm": after["lip007_id"]}
    print("Same-hash header gap suspended both warm and cold EVM drivers until catch-up", flush=True)


def _wire_bytes(blocks):
    return sum(len(block["wire"]) // 2 for block in blocks)


def _check_limit(rpc, report, reopen, activate, path, saved, height, *, byte_limit=False):
    path.write_text(json.dumps(saved), encoding="utf8")
    with reopen(path, main_sequence=False) as evm:
        activate(rpc, evm, report)
        require(evm(rpc, "state")["evm_height"] == height - 1, "Unexpected selected prefix")
        accepted = evm(rpc, "mine")
        previous = path.read_bytes()
        blocks = json.loads(previous)["blocks"]
        size = _wire_bytes(blocks)
        require(accepted["evm_height"] == height and len(blocks) == height + 1 and
                (size == 4_000_000 if byte_limit else len(blocks) == 256), "Archive limit not reached exactly")
        evm(rpc, "mine", expected_error="private EVM archive limit reached")
        require(path.read_bytes() == previous and evm(rpc, "state") == accepted, "Failed append changed state")
    with reopen(path, main_sequence=False) as fresh:
        activate(rpc, fresh, report)
        require(fresh(rpc, "state") == accepted, "Exact-limit archive failed cold restart")
    return {"blocks": len(blocks), "bytes": size, "height": height, "tip": accepted["lip007_id"],
            "restart": True, "overflow_rejected": True}


def _check_archives(rpc, out, report, archive, reopen, activate):
    saved = json.loads(archive.read_bytes())
    original = saved["blocks"]
    wires = [entry["wire"] for entry in original]
    stamp = report["proofs"][-1]["time"]
    # Retain a shorter, distinct fork while the primary branch grows.
    rival = _share(rpc, report, [], 1, stamp)
    blocks = list(original)
    for height in range(103, 255):
        stamp += 42
        child = _share(rpc, report, wires, (height - 1) % 2, stamp)
        wires.append(child["wire"])
        blocks.append(child)
    count = _check_limit(rpc, report, reopen, activate, out / "count.json",
                         {**saved, "blocks": blocks + [rival]}, 255)
    print("Reopened 256 retained proofs after refusing the 257th", flush=True)

    # Fill the proof-only sibling with distinct opaque byte strings. It has
    # just one block of work, so it never supplies EVM transactions or state.
    # Leave exactly one empty native block for the selected branch.
    empty = HEADER.size + 4
    remaining = 4_000_000 - _wire_bytes(original) - 2 * empty
    bodies = [f"{i:02x}" * 100_000 for i in range(39)]
    tail = remaining - len(bodies) * 100_004 - 4
    require(0 < tail <= 100_000, "Invalid size for proof-only sibling")
    bodies.append("ff" * tail)
    large = _share(rpc, report, [], 0, stamp, bodies)
    size = _check_limit(rpc, report, reopen, activate, out / "size.json",
                        {**saved, "blocks": original + [large]}, 103, byte_limit=True)
    report["archive_checks"] = {"count": count, "size": size}
    print("Reopened 4,000,000 wire bytes after refusing overflow", flush=True)


def check_recovery(bindir, out, report, archive, reopen, activate):
    _check_clock(bindir, out, report, archive, reopen, activate)
    save(out, report)
    with running(bindir, out, report) as rpc:
        with reopen(archive) as evm:
            activate(rpc, evm, report)
            _check_readiness(rpc, evm, report, archive, reopen, activate)
        save(out, report)
        _check_archives(rpc, out, report, archive, reopen, activate)
        require(rpc.verifychain(4, 0), "Litecoin verifychain failed")
