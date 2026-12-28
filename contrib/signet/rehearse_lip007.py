#!/usr/bin/env python3
"""Run one complete v3 registration vote on a copy of a stopped private BIP8 rehearsal."""
import argparse
import json
from pathlib import Path
import shutil
import struct

from rehearse_bip8 import CHALLENGE, mine, node, require, submit
from test_framework.lip007 import GENESIS, RULES, check_job, solve
from test_framework.messages import hash256
from test_framework.script import CScript, OP_RETURN

SLOT = 7
WINDOW = 8064
MINIMUM = 4033


def write_report(dest, report):
    (dest / "registration.json").write_text(json.dumps(report, indent=2) + "\n", encoding="ascii")


def registration(rpc, scope):
    return rpc("getlip005registration", scope["registration"], rpc("getbestblockhash"))


def propose(rpc):
    peg = rpc("getlip005info")
    require(peg["network"] == "signet" and peg["nextactive"] and peg["height"] == 432, "Expected the normal BIP8 run")
    require(peg["slots"][SLOT] is None and peg["slots"][255] is not None, "Unexpected initial slots")
    params = peg["parameters"]
    require((params["lifecyclewindow"], params["lifecyclethreshold"]) == (WINDOW, MINIMUM), params)
    name = b"Signet v3"
    payload = b"LIP5\x01\x01" + bytes([SLOT, len(name)]) + name
    payload += bytes.fromhex(GENESIS + RULES) + struct.pack("<HB", 1, 1)
    script = CScript([OP_RETURN, payload])
    origin = submit(rpc, script=script)
    network = bytes.fromhex(rpc("getblockhash", 0))[::-1]
    reg = rpc("getlip005info")["slots"][SLOT]
    expected = hash256(b"LIP5/reg" + network + bytes([SLOT]) + bytes.fromhex(origin)[::-1] + struct.pack("<I", 1))
    require(reg == expected.hex(), (reg, expected.hex()))
    scope = {"networkgenesis": network.hex(), "registration": reg}
    state = registration(rpc, scope)
    require(state["proposal"] == script.hex() and state["origin"] == {"blockhash": origin, "vout": 1}, state)
    require(state["vote"]["lastvote"] == 433 + WINDOW and state["vote"]["action"] == "activate", state)
    print("Proposed slot", SLOT, "at block", state["height"], reg, flush=True)
    return scope, state


def pending(rpc, scope, height, count):
    state = registration(rpc, scope)
    info = rpc("getlip007info", scope)
    require(state["height"] == height and state["state"] == "proposed", state)
    require(state["vote"]["approvals"] == count and state["activation"] is None, state)
    require(not info["eligible"] and info["state"] == "proposed", info)
    print("Block", height, "approvals", count, "still pending", flush=True)
    return {"height": height, "approvals": count, "state": state["state"], "eligible": info["eligible"]}


def vote(rpc, out, report):
    scope, proposal = report["scope"], report["proposal"]
    ack = bytes.fromhex(proposal["vote"]["ackscript"])
    start = proposal["height"]
    last = proposal["vote"]["lastvote"]
    checks = report["pending"] = [pending(rpc, scope, start, 0)]
    for count in range(1, MINIMUM + 1):
        submit(rpc, script=ack)
        if count in (1, 1000, 2000, 3000, MINIMUM - 1, MINIMUM):
            checks.append(pending(rpc, scope, start + count, count))
            write_report(out, report)
    mine(rpc, WINDOW - MINIMUM - 1)
    checks.append(pending(rpc, scope, last - 1, MINIMUM))
    require(rpc("getlip005info")["slots"][255] is None, "Placeholder did not expire")
    mine(rpc, 1)
    state = registration(rpc, scope)
    tip = rpc("getblockhash", last)
    require(state["height"] == last and state["activation"] == tip and state["state"] == "active", state)
    require(state["vote"] is None and state["vaultbalance"] == 0, state)
    info = rpc("getlip007info", scope)
    require(info["state"] == "active" and info["eligible"] and not info["syncing"], info)
    require(info["heights"] == {"litecoin": last, "sidechain": 0}, info)
    require(info["tips"] == {"litecoin": tip, "sidechain": GENESIS}, info)
    require(info["reference"] == {"height": last, "hash": tip} and info["litecoinlag"] == 0, info)
    report.update(decision=state, genesis=info)
    write_report(out, report)
    print("Activated at", last, "eligible v3 genesis", info["tips"]["sidechain"], flush=True)


def check_work(rpc, out, report):
    scope = report["scope"]
    info = rpc("getlip007info", scope)
    require(info == report["genesis"], "Genesis did not persist after restart")
    mine(rpc, 1)
    info = rpc("getlip007info", scope)
    require(info["eligible"] and info["litecoinlag"] == 1, info)
    owner = "42" * 32
    job = rpc("getlip007job", scope, info["tips"], 0, owner)
    header = check_job(job, 0, 1, owner, info["heights"]["litecoin"])
    solved = solve(header, 8, job["target"])
    child = hash256(b"LIP7/id" + solved).hex()
    reply = rpc("submitlip007work", scope, job["jobid"], solved[-8:].hex())
    require(reply["status"] == "accepted" and reply["child"] == child, reply)
    tip = rpc("getlip007info", scope)
    require(tip["eligible"] and not tip["syncing"] and tip["state"] == "active", tip)
    require(tip["heights"]["sidechain"] == 1 and tip["tips"]["sidechain"] == child, tip)
    require(tip["reference"]["hash"] == tip["tips"]["litecoin"] and tip["litecoinlag"] == 0, tip)
    report.update(work=reply, tip=tip)
    write_report(out, report)
    print("Accepted first native sidechain block", child, "lag", tip["litecoinlag"], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", required=True, type=Path)
    parser.add_argument("--source", required=True, type=Path, help="Stopped normal data directory from rehearse_bip8.py")
    parser.add_argument("--output", required=True, type=Path, help="New folder for the vote and report")
    opts = parser.parse_args()
    src, out = opts.source.resolve(), opts.output.resolve()
    require(src != out and src not in out.parents, "Output must be separate")
    conf = (src / "litecoin.conf").read_text(encoding="ascii").splitlines()
    require(conf == ["signet=1", "networkactive=0", "listen=0", "dnsseed=0", "discover=0",
                     "listenonion=0", "disablewallet=1", "assumevalid=0", "[signet]", "connect=0",
                     "signetlegacy=1", "signetchallenge=" + CHALLENGE], "Use a clean offline rehearsal profile")
    require((src / "signet/debug.log").read_text().rstrip().endswith("Shutdown: done"), "Source must be stopped")
    out.mkdir(parents=True, exist_ok=False)
    data = out / "node"
    shutil.copytree(src, data)
    with node(opts.bindir, data) as rpc:
        scope, proposal = propose(rpc)
    with (data / "litecoin.conf").open("a", encoding="ascii") as config:
        config.write("lip007registration=" + scope["registration"] + "\n")
    report = {"scope": scope, "proposal": proposal}
    write_report(out, report)
    with node(opts.bindir, data) as rpc:
        vote(rpc, out, report)
    with node(opts.bindir, data) as rpc:
        check_work(rpc, out, report)
    with node(opts.bindir, data) as rpc:
        require(rpc("getlip007info", scope) == report["tip"], "Sidechain did not persist after restart")
        require(registration(rpc, scope)["activation"] == report["decision"]["activation"], "Decision changed")
        require(rpc("verifychain", 4, 0), "Litecoin verifychain failed")
    report["restart_verified"] = True
    report["verifychain"] = True
    write_report(out, report)
    print("PASS", flush=True)


if __name__ == "__main__":
    main()
