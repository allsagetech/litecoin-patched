#!/usr/bin/env python3
"""Exercise private Signet BIP8, using separate fresh directories for both paths."""
import argparse
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'test' / 'functional'))
from test_framework.blocktools import add_witness_commitment, create_block
from test_framework.messages import CTxOut
from test_framework.script import CScript, OP_RETURN

CHALLENGE = "0b4c49503030352d42495038"
STANDARD = ["segwit", "mweb", "signet"]
RULES = STANDARD + ["lip005"]
BIT = 6
SLOT = 255


def require(condition, details):
    if not condition:
        raise AssertionError(details)


@contextmanager
def node(bindir, data, profile="private"):
    settings = ["signet=1", "networkactive=0", "listen=0", "dnsseed=0", "discover=0",
                "listenonion=0", "disablewallet=1", "assumevalid=0", "[signet]", "connect=0"]
    if profile in ("private", "legacy"):
        settings.append("signetlegacy=1")
    if profile == "private":
        settings.append("signetchallenge=" + CHALLENGE)
    if not data.exists():
        data.mkdir()
        (data / "litecoin.conf").write_text("\n".join(settings) + "\n", encoding="ascii")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    common = ["-signet", f"-datadir={data}", f"-rpcport={port}"]
    if profile == "private":
        # The first 61,340 blocks advance median time by about 10,224 seconds.
        # Leave room for that history before the two-node relay uses wall time.
        node_clock = [f"-mocktime={int(time.time()) - 3 * 3600}"]
    else:
        node_clock = []
    with (data / "process.log").open("a") as log:
        proc = subprocess.Popen([bindir / "litecoind", *common, *node_clock, "-printtoconsole=0",
                                 "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1"],
                                stdout=log, stderr=log)
        def rpc(method, *args, expect_error=None):
            command = [bindir / "litecoin-cli", *common, "-rpcconnect=127.0.0.1", method]
            command += [arg if isinstance(arg, str) else json.dumps(arg) for arg in args]
            result = subprocess.run(command, capture_output=True, text=True, timeout=90)
            if expect_error is not None:
                require(result.returncode and expect_error in result.stderr, (method, result.stderr))
                return
            if result.returncode:
                raise RuntimeError(f"{method} failed: {result.stderr.strip()}")
            text = result.stdout.strip()
            if not text:
                return None
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return text
        ready = False
        try:
            deadline = time.monotonic() + 45
            while True:
                if proc.poll() is not None:
                    raise RuntimeError("Startup failed. See " + str(data / "process.log"))
                try:
                    info = rpc("getblockchaininfo")
                    ready = True
                    break
                except RuntimeError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.15)
            require(info["chain"] == "signet", info)
            if profile == "private":
                require(info["signet_challenge"] == CHALLENGE, info)
            network = rpc("getnetworkinfo")
            require(not network["networkactive"] and network["connections"] == 0, network)
            yield rpc
        finally:
            if proc.poll() is None:
                if ready:
                    rpc("stop")
                else:
                    proc.terminate()
                proc.wait(timeout=45)
            if ready:
                require(proc.returncode == 0, proc.returncode)


def check(rpc, height, state, following, activation=None, count=None):
    report = rpc("getdeploymentinfo")
    d = report["deployments"]["lip005"]
    b = d["bip8"]
    peg = rpc("getlip005info")
    require(d["type"] == "bip8" and b["start_height"] == 144, d)
    require(report["height"] == peg["height"] == height and peg["bestblock"] == report["hash"], report)
    require((b["status"], b["status_next"]) == (state, following), d)
    active = following == "active"
    require(peg["nextactive"] == d["active"] == active, d)
    require(peg["activationheight"] == d.get("height") == activation, (peg["activationheight"], d))
    if count is not None:
        stats = b["statistics"]
        require((b["bit"], stats["threshold"], stats["period"], stats["count"]) == (6, 108, 144, count), d)
    template = rpc("getblocktemplate", {"rules": RULES})
    require(template["height"] == height + 1 and template["rules"].count("!lip005") == int(active), template)
    if following in ("started", "locked_in"):
        require(template["vbavailable"].get("!lip005") == BIT and template["version"] & (1 << BIT), template)
    if active:
        rpc("getblocktemplate", {"rules": STANDARD}, expect_error="lip005")
    print(f"tip {height:3}  {state} -> {following}  votes={count}  activation={activation}", flush=True)
    return {"height": height, "hash": report["hash"], "deployment": d,
            "nextactive": peg["nextactive"], "activationheight": peg["activationheight"],
            "template_rules": template["rules"], "slot": peg["slots"][SLOT]}


def mine(rpc, n):
    result = rpc("generatetodescriptor", n, "raw(51)")
    require(len(result) == n, "Unexpected number of generated blocks")


def submit(rpc, *, signal=True, script=None):
    template = rpc("getblocktemplate", {"rules": RULES})
    require(not template["transactions"], "Expected an empty block")
    block = create_block(tmpl=template)
    if not signal:
        block.nVersion &= ~(1 << BIT)
    if script is not None:
        block.vtx[0].vout.append(CTxOut(0, script))
    add_witness_commitment(block)
    block.solve()
    result = rpc("submitblock", block.serialize().hex())
    require(result is None and rpc("getbestblockhash") == block.hash, (result, block.hash))
    return block.hash


def exercise(bindir, data, delayed):
    records = []
    activation = 576 if delayed else 432
    name = b"Rehearsal"
    proposal = CScript([OP_RETURN, b"LIP5\x01\x01" + bytes([SLOT, len(name)]) + name
                        + b"\x11" * 32 + b"\x22" * 32 + struct.pack("<HB", 1, 1)])
    with node(bindir, data) as rpc:
        records.append(check(rpc, 0, "defined", "defined"))
        mine(rpc, 143)
        records.append(check(rpc, 143, "defined", "started"))
        mine(rpc, 1)
        records.append(check(rpc, 144, "started", "started", count=1))
        if delayed:
            mine(rpc, 106)
            for _ in range(37):
                submit(rpc, signal=False)
            records.append(check(rpc, 287, "started", "started", count=107))
            mine(rpc, 108)
            for _ in range(36):
                submit(rpc, signal=False)
            records.append(check(rpc, 431, "started", "locked_in", count=108))
        else:
            mine(rpc, 143)
            records.append(check(rpc, 287, "started", "locked_in", count=144))
        mine(rpc, 1)
        records.append(check(rpc, activation - 144, "locked_in", "locked_in"))
        mine(rpc, 142)
        records.append(check(rpc, activation - 2, "locked_in", "locked_in"))
        submit(rpc, script=proposal)
        before = check(rpc, activation - 1, "locked_in", "active", activation)
        require(before["slot"] is None, "Proposal counted before activation")
        records.append(before)
        tip = submit(rpc, script=proposal)
        active = check(rpc, activation, "active", "active", activation)
        require(active["slot"] is not None, "Missing registration after activation")
        registration = rpc("getlip005registration", active["slot"], tip)
        require(registration["state"] == "proposed" and registration["origin"]["blockhash"] == tip, registration)
        records.append(active)
        rpc("invalidateblock", tip)
        require(check(rpc, activation - 1, "locked_in", "active", activation) == before, "Disconnect mismatch")
        rpc("reconsiderblock", tip)
        require(check(rpc, activation, "active", "active", activation) == active, "Reconnect mismatch")
    with node(bindir, data) as rpc:
        require(check(rpc, activation, "active", "active", activation) == active, "Restart mismatch")
        require(rpc("getlip005registration", active["slot"], tip) == registration, "Registration mismatch")
        require(rpc("verifychain", 4, 0), "verifychain failed")
    return {"states": records, "registration": registration, "reconnect_restart_verifychain": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", required=True, type=Path)
    parser.add_argument("--output", type=Path, help="New directory for isolated data and results")
    opts = parser.parse_args()
    if opts.output is None:
        out = Path(tempfile.mkdtemp(prefix="lip005-signet-"))
    else:
        out = opts.output.resolve()
        out.mkdir(parents=True, exist_ok=False)
    print(f"Private Signet rehearsal in {out}", flush=True)
    results = {}
    for profile in ("default", "legacy"):
        with node(opts.bindir, out / profile, profile) as rpc:
            require("lip005" not in rpc("getdeploymentinfo")["deployments"], profile)
            require(not rpc("getlip005info")["nextactive"], profile)
            print(f"{profile} Signet remains disabled", flush=True)
    for key in ("normal", "delayed"):
        print(key, flush=True)
        results[key] = exercise(opts.bindir, out / key, key == "delayed")
        (out / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="ascii")
    print("PASS", flush=True)


if __name__ == "__main__":
    main()
