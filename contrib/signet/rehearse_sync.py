#!/usr/bin/env python3
"""Two local Litecoin nodes and two LIP007 services on a disposable private Signet."""
import argparse
from contextlib import contextmanager
from decimal import Decimal
import json
from pathlib import Path
import shutil
import socket
import subprocess
import time

from rehearse_peg import (CHALLENGE, COIN, WALLET, address, check_balance, mine, registration,
                          require, save, side)
from rehearse_reward import key_program
from rehearse_auxpow import signed_transfer, enqueue
from test_framework.util import PortSeed, get_rpc_proxy, rpc_url

HOST = "127.0.0.1"
WALLET_B = "sync-receiver"
VAULT = 98200000


def free_ports():
    sockets = []
    try:
        for _ in range(4):
            s = socket.socket()
            s.bind((HOST, 0))
            sockets.append(s)
        return dict(zip(("A", "B", "litecoin", "sidechain"), [s.getsockname()[1] for s in sockets]))
    finally:
        for s in sockets:
            s.close()


def prepare(source, out):
    source = source.resolve()
    require(not out.exists() and source not in out.parents, "Choose a new run outside the source")
    prior = json.loads((source / "report.json").read_text())
    src = source / "node"
    scope = prior["scope"]
    require(prior["restart"] and prior["verifychain"] and prior["disconnect_reconnect"] and
            prior["final"]["vault"] == VAULT, "Expected the completed dual withdrawal run")
    require((src / "signet/debug.log").read_text().rstrip().endswith("Shutdown: done"), "Stop source first")
    config = (src / "litecoin.conf").read_text()
    clock = prior.get("node_mocktime")
    if clock is None:  # Older dual-exit reports stored it only in the node configuration.
        clock, = [int(line.split("=", 1)[1]) for line in config.splitlines() if line.startswith("mocktime=")]
    require(type(clock) is int and clock > 0, "Expected a private rehearsal clock")
    require(config.splitlines() == ["signet=1", "networkactive=0", "listen=0", "dnsseed=0", "discover=0",
            "listenonion=0", "disablewallet=0", f"mocktime={clock}", "assumevalid=0", "[signet]",
            "connect=0", "signetlegacy=1", "signetchallenge=" + CHALLENGE,
            "lip007registration=" + scope["registration"]], "Wrong private Signet configuration")
    out.mkdir(parents=True, mode=0o700)
    shutil.copytree(src, out / "A")
    (out / "B").mkdir(mode=0o700)
    (out / "B/litecoin.conf").write_text(config, encoding="ascii")
    require([f.name for f in (out / "B").iterdir()] == ["litecoin.conf"], "New node is not empty")
    r = {"scope":scope, "units":"litoshis", "ports":free_ports(), "expected":prior["final"]["tip"],
         "initial_vault":prior["final"]["outpoint"], "others":prior["others"], "miners":prior["miners"],
         "payout":prior["payment"]["txid"], "spends":prior["spends"], "checkpoints":[],
         "node_mocktime":clock, "clock":clock}
    save(out, r)
    return r


def wait_for(label, fn, timeout=180):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = fn()
        if result:
            return result
        time.sleep(0.15)
    raise RuntimeError("Timed out waiting for " + label)


@contextmanager
def node(bindir, out, r, name, online=True):
    data, ports = out / name, r["ports"]
    port = ports[name]
    common = ["-signet", f"-datadir={data}", f"-rpcport={port}"]
    opts = ["-printtoconsole=0", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
            "-onlynet=ipv4", "-fixedseeds=0", "-dnsseed=0", "-discover=0", "-listenonion=0",
            f"-mocktime={r['clock']}", "-connect=0"]
    if online:
        opts.extend(["-networkactive=1", "-rpcservertimeout=6"])
        if name == "A":
            opts.extend(["-listen=1", f"-bind={HOST}:{ports['litecoin']}", f"-port={ports['litecoin']}"])
        else:
            opts.append("-listen=0")
        direction = "bind" if name == "A" else "connect"
        opts.append(f"-lip007{direction}={HOST}:{ports['sidechain']}")
    else:
        opts += ["-networkactive=0", "-listen=0"]
    with (out / (name+".log")).open("a") as log:
        proc = subprocess.Popen([bindir / "litecoind", *common, *opts], stdout=log, stderr=log)
        rpc = None
        try:
            def ready():
                require(proc.poll() is None, "Node " + name + " failed to start. Check its process log.")
                return subprocess.run([bindir / "litecoin-cli", *common, "getblockcount"],
                                      timeout=90, capture_output=True).returncode == 0
            wait_for("startup of " + name, ready)
            PortSeed.n = 0
            rpc = get_rpc_proxy(rpc_url(str(data), 0, "signet", f"{HOST}:{port}"), int(name=="B"), timeout=600)
            chain = rpc.getblockchaininfo()
            require(chain["chain"] == "signet" and chain["signet_challenge"] == CHALLENGE, "Wrong challenge")
            net = rpc.getnetworkinfo()
            require(net["networkactive"] == online and net["connections"] == 0, "Unexpected node networking")
            print(name, "started", proc.pid, "at", chain["blocks"], "online", online, flush=True)
            yield rpc
        finally:
            if proc.poll() is None:
                if rpc is not None:
                    subprocess.run([bindir / "litecoin-cli", *common, "stop"], timeout=150, capture_output=True, check=True)
                else:
                    proc.terminate()
                proc.wait(timeout=180)
            if rpc is not None:
                require(proc.returncode == 0, "Shutdown failed: " + name)


def connect(a, b, r):
    p2p = f"{HOST}:{r['ports']['litecoin']}"
    b.addnode(p2p, "onetry")
    def ready():
        one, two = a.getpeerinfo(), b.getpeerinfo()
        return (len(one) == len(two) == 1 and one[0]["inbound"] and not two[0]["inbound"] and
                one[0]["addr"].startswith(HOST+":") and two[0]["addr"] == p2p and
                min(one[0]["version"], two[0]["version"]) > 0)
    wait_for("one loopback Litecoin connection", ready, 30)


def catch_up(source, observer, scope, label):
    expected = source.getlip007info(scope)
    block = source.getbestblockhash()
    height = source.getblockcount()
    last = [-1, 0]
    def litecoin():
        chain = observer.getblockchaininfo()
        if time.monotonic()-last[1] > 10 or chain["blocks"]//10000 > last[0]:
            print(label, "Litecoin", chain["blocks"], "of", height, "headers", chain["headers"], flush=True)
            last[:] = [chain["blocks"]//10000, time.monotonic()]
        return chain["bestblockhash"] == block and not chain["initialblockdownload"]
    wait_for(label + " Litecoin tip", litecoin, 600)
    print(label, "Litecoin synchronized", height, flush=True)
    wait_for(label + " LIP007 tip", lambda: observer.getlip007info(scope) == expected, 360)
    print(label, "LIP007 synchronized", expected["heights"]["sidechain"], flush=True)
    return expected


def compare(a, b, r, label, *, connected=True):
    scope = r["scope"]
    info = a.getlip007info(scope)
    require(b.getlip007info(scope) == info and info["eligible"] and not info["syncing"], "LIP007 tip mismatch")
    tips = info["tips"]
    chains = [n.getblockchaininfo() for n in (a,b)]
    for field in ("bestblockhash", "blocks", "chainwork"):
        require(chains[0][field] == chains[1][field], ("Litecoin mismatch", field))
    require(tips["litecoin"] == chains[0]["bestblockhash"], "Wrong Litecoin reference")
    for n in (a,b):
        peers = n.getpeerinfo()
        require(len(peers)==int(connected) and all(p["addr"].startswith(HOST+":") for p in peers),
                "Unexpected Litecoin peer")
    require(a.getlip005info() == b.getlip005info(), "Peg state differs")
    reg = registration(a, scope)
    require(registration(b, scope) == reg and reg["state"] == "active", "Registration differs")
    total = VAULT + (COIN if "new_deposit" in r else 0)
    expected = {"txid":r["new_deposit"], "vout":0} if "new_deposit" in r else r["initial_vault"]
    if "payment" in r:
        total -= NET + SHARE
        expected = {"txid":r["payment"]["txid"], "vout":1}
    require(reg["outpoint"] == expected and reg["vaultbalance"] == total, "Vault mismatch")
    for n in (a,b):
        require(n.gettxout(reg["outpoint"]["txid"], reg["outpoint"]["vout"])["value"] * COIN == total,
                "Missing vault backing")
    paid = {}
    for k,m in r["miners"].items():
        req = a.getlip007request(scope, tips, m["request"])
        require(req == b.getlip007request(scope, tips, m["request"]) and req["phase"] == "paid" and
                req["projected"]["phase"] == "paid" and not req["reserved"], "Old payout not reconciled")
        paid[k] = req["phase"]
        for n in (a,b):
            check_balance(n, scope, tips, m["program"])
            check_balance(n, scope, tips, m["peer"])
            spend = r["spends"][k]
            require(n.gettxout(spend["txid"], 0)["value"] * COIN == spend["value"], "Missing prior wallet spend")
    programs = {k:v["owner"] for k,v in r["others"].items()}
    programs.update(r.get("programs", {}))
    accs = {}
    for k,program in programs.items():
        acc = a.getlip007account(scope, tips, program)
        require(acc == b.getlip007account(scope, tips, program) and acc["queued"] is None, ("Account differs", k))
        accs[k] = {f:acc[f] for f in ("spendable","immature","reserved","pending","nextsequence")}
    require(sum(sum(acc[f] for f in ("spendable","immature","reserved","pending")) for acc in accs.values()) == total,
            "Account total does not match vault")
    targets = []
    for mode in [0,1]:
        jobs = [n.getlip007job(scope, tips, mode, programs["first"]) for n in (a,b)]
        for key in ("parent","target","height","reference","body","fees"):
            require(jobs[0][key] == jobs[1][key], ("Job differs", mode, key))
        targets.append(jobs[0]["target"])
    require(targets[0]==targets[1], "Target differs by mode")
    result = {"name":label, "info":info, "chainwork":chains[0]["chainwork"], "vault":reg["vaultbalance"],
              "outpoint":reg["outpoint"], "paid":paid, "accounts":accs, "next_target":targets[0],
              "peers_per_node":int(connected)}
    r["checkpoints"].append(result)
    print("MATCH", label, info["heights"], "lag", info["litecoinlag"], "vault", result["vault"], flush=True)
    return result


def bootstrap(bindir, out, r):
    with node(bindir, out, r, "A") as a, node(bindir, out, r, "B") as b:
        require(a.getlip007info(r["scope"]) == r["expected"], "Expected previous settled chain")
        require(b.getblockcount() == 0 and not b.listwallets(), "B must start fresh")
        r["genesis_B"] = {"blocks":b.getblockcount(), "wallets":b.listwallets(), "hash":b.getbestblockhash()}
        save(out, r)
        connect(a,b,r)
        catch_up(a,b,r["scope"],"initial")
        checkpoint = compare(a,b,r,"from_genesis")
        for k,x in r["others"].items():
            require(all(checkpoint["accounts"][k][f]==x[f] for f in ("spendable","immature","nextsequence")),k)
        r["bootstrap"] = True
        save(out, r)

def bitcoin_wallet(n, name):
    return n / ("wallet/" + name)


def accept_litecoin(sender, receiver, txhex, label):
    txid = sender.sendrawtransaction(txhex)
    wait_for(label + " in remote mempool", lambda: txid in receiver.getrawmempool(), 80)
    print("RELAY", label, "received by remote mempool", txid, flush=True)
    block = mine(receiver)
    require(len(block.vtx)==2 and block.vtx[1].hash==txid, "Unexpected Litecoin block")
    wait_for("mined Litecoin block", lambda: sender.getbestblockhash()==block.hash)
    for n in (sender, receiver):
        n.syncwithvalidationinterfacequeue()
        require(txid not in n.getrawmempool(), "Transaction still pending")
    return txid


def top_up(a, b, r, out, keys):
    from test_framework.lip005_deposits import review
    scope = r["scope"]
    sender = bitcoin_wallet(a, WALLET)
    dest = bitcoin_wallet(b, WALLET_B)
    dest_script = address(dest)
    coin = next(x for x in sender.listunspent() if x["spendable"] and x["amount"] > 2)
    funding = {"txid":coin["txid"], "vout":coin["vout"]}
    payment = a.createrawtransaction([funding], {dest_script["address"]:Decimal(2),
        sender.getrawchangeaddress("bech32"):coin["amount"]-Decimal(2)-Decimal("0.0001")})
    signed = sender.signrawtransactionwithwallet(payment)
    require(signed["complete"], "Funding signature failed")
    r["funding"] = accept_litecoin(a,b,signed["hex"],"Litecoin A to B")
    require(dest.getbalance()*COIN==2*COIN, "B did not receive funding")
    save(out,r)
    tip = b.getbestblockhash()
    draft = dest.walletcreatefundedlip005psbt(scope, tip, *keys["receiver"], COIN, 10000)
    txid, _ = review(dest, draft, scope, tip, keys["receiver"][1], COIN, VAULT, 10000)
    signed = dest.walletprocesspsbt(draft["psbt"], True, "ALL")
    require(signed["complete"], "B top-up signature failed")
    txhex = dest.finalizepsbt(signed["psbt"])["hex"]
    require(accept_litecoin(b,a,txhex,"LIP005 top-up B to A")==txid, "Incorrect deposit")
    r["new_deposit"] = txid
    save(out,r)
    for _ in range(22):
        mine(a)
    wait_for("23 confirmations", lambda: b.getbestblockhash()==a.getbestblockhash())
    for depth,worker,peer in ((23,b,a),(24,a,b)):
        if depth == 24:
            mine(b)
            wait_for("24 confirmations", lambda: a.getbestblockhash()==b.getbestblockhash())
        require(worker.gettxout(txid,0)["confirmations"]==depth, "Unexpected confirmation count")
        side(worker, scope, r["programs"]["native"])
        catch_up(worker,peer,scope,"deposit " + str(depth))
        data = compare(a,b,r,"deposit_"+str(depth))
        acc = data["accounts"]["receiver"]
        require((acc["spendable"],acc["pending"]) == ((0,COIN) if depth==23 else (COIN,0)), acc)
        save(out,r)


def find_key(w, program):
    keys = [key_program(w.getaddressinfo(addr)) for addr in w.getaddressesbylabel("")]
    match, = [key for key in keys if key[1]==program]
    return match


def start_wallets(a,b,r,out):
    require(not b.listwallets(), "B already has a wallet")
    b.createwallet(WALLET_B, False, False, "", False, True, True)
    first, second = bitcoin_wallet(a,WALLET), bitcoin_wallet(b,WALLET_B)
    require(second.getbalance()==0 and WALLET_B not in a.listwallets(), "Wallet isolation")
    keys = {"first":find_key(first,r["others"]["first"]["owner"]),
            "receiver":key_program(address(second)), "native":key_program(address(second)),
            "auxpow":key_program(address(first))}
    r["programs"] = {k:v[1] for k,v in keys.items() if k!="first"}
    require(len({*r["programs"].values(), *[x["owner"] for x in r["others"].values()]})==6,"Reused program")
    r["relayed"] = []
    save(out,r)
    return keys


def relay(sender, receiver, r, tips, tx, label):
    scope = r["scope"]
    def queued(n):
        return n.getlip007account(scope,tips,tx["owner"])["queued"]
    require(queued(sender) is None and queued(receiver) is None, "Expected empty queues")
    enqueue(sender, scope, tips, tx)
    expected = {"sequence":tx["sequence"], "txid":tx["txid"]}
    wait_for("LIP007 relay "+label,lambda:queued(receiver)==expected,60)
    require(queued(sender)==expected,"Origin lost queued transfer")
    r["relayed"].append({"direction":label,"owner":tx["owner"], "txid":tx["txid"],
                         "sequence":tx["sequence"],"fee":tx["fee"],"remote_queued":queued(receiver)})
    print("RELAY",label,tx["txid"],"appeared on other node before mining",flush=True)


def exchange(a,b,r,out,keys):
    from rehearse_alternating import mine_child
    scope = r["scope"]
    for mode,origin,peer,wallet,src,dst,amount,fee,label in [
            (0,a,b,WALLET,"first","receiver",2000000,12000,"A to B"),
            (1,b,a,WALLET_B,"receiver","first",1200000,8000,"B to A")]:
        info = origin.getlip007info(scope)
        tips = info["tips"]
        prior = r["checkpoints"][-1]["accounts"]
        seq = prior[src]["nextsequence"]
        tx = signed_transfer(bitcoin_wallet(origin,wallet),scope,tips,keys[src],seq,keys[dst],amount,fee)
        relay(origin,peer,r,tips,tx,label)
        row, _ = mine_child(peer,r,info,info["heights"]["sidechain"]+1,mode,[tx])
        r["relayed"][-1].update(amount=amount,block=row,miner_node=label[-1])
        catch_up(peer,origin,scope,label)
        state = compare(a,b,r,"transfer_"+label[-1])["accounts"]
        require(state[src]["nextsequence"]==seq+1 and state[src]["spendable"]==prior[src]["spendable"]-amount-fee,
                "Sender debit incorrect")
        require(state[dst]["spendable"]==prior[dst]["spendable"]+amount,"Receiver credit incorrect")
        require(state[row["miner"]]["immature"]==fee, "Fee reward incorrect")
        save(out,r)
    side(b,scope,r["programs"]["native"])
    catch_up(b,a,scope,"refresh")
    compare(a,b,r,"two_way")
    r["two_way"] = True
    save(out,r)


def outage(a,bindir,out,r):
    scope = r["scope"]
    wait_for("B disconnect",lambda:not a.getpeerinfo())
    start = a.getlip007info(scope)
    for _ in range(3):
        mine(a)
    for _ in range(2):
        side(a,scope,r["programs"]["auxpow"])
    end = a.getlip007info(scope)
    require(end["heights"] == {"litecoin":start["heights"]["litecoin"]+3,
                                "sidechain":start["heights"]["sidechain"]+2},"Wrong offline extension")
    r["outage"]={"before":start,"after":end}
    save(out,r)
    print("B stopped. A advanced both chains",end["heights"],flush=True)
    with node(bindir,out,r,"B") as b:
        require(b.getbestblockhash() == start["tips"]["litecoin"], "B should still be behind")
        connect(a,b,r)
        catch_up(a,b,scope,"reconnect")
        state = compare(a,b,r,"reconnected")
        require(state["accounts"]==r["checkpoints"][-2]["accounts"], "Account mismatch on reconnect")
        r["reconnected"] = True
        save(out,r)


def live(bindir,out,r):
    require(r["bootstrap"], "Both chains must be synchronized")
    # Use advancing time for Litecoin mempool announcements.
    r["clock"] = 0
    with node(bindir,out,r,"A") as a:
        with node(bindir,out,r,"B") as b:
            connect(a,b,r)
            catch_up(a,b,r["scope"],"restart")
            keys = start_wallets(a,b,r,out)
            top_up(a,b,r,out,keys)
            exchange(a,b,r,out,keys)
        outage(a,bindir,out,r)

from rehearse_peg import (CScript, OP_RETURN, VOTE_CHECKPOINTS, VOTE_CLOCK_STEP, check_vote,
                          check_voting_profile, hash256)
from test_framework.lip007 import check_owned_payout
import struct

NET, SHARE = 10_000_000, 10_000


def proposal(a,b,r,out):
    scope = r["scope"]
    tips = b.getlip007info(scope)["tips"]
    w = bitcoin_wallet(b,WALLET_B)
    dest = address(w)
    witness,owner = find_key(w,r["programs"]["receiver"])
    account = b.getlip007account(scope,tips,owner)
    seq = account["nextsequence"]
    ref = b.getblockcount()
    reg = bytes.fromhex(scope["registration"])
    script = bytes.fromhex(dest["scriptPubKey"])
    terms = struct.pack("<32sQIB",bytes.fromhex(owner),seq,ref,len(script))+script+struct.pack("<QQ",NET,SHARE)
    req = hash256(b"LIP5/request"+reg+terms)
    action = {"type":"request","destination":script.hex(),"net":NET,"share":SHARE}
    tx = w.signlip007transaction(scope,tips,witness,owner,seq,0,action)
    require(tx["request"]==req.hex(), "Withdrawal mismatch")
    relay(b,a,r,tips,tx,"withdrawal B to A")
    side(a,scope,r["programs"]["auxpow"],transaction=tx)
    catch_up(a,b,scope,"reservation")
    state = compare(a,b,r,"withdrawal_reserved")
    require(state["accounts"]["receiver"]["reserved"]==NET+SHARE,"Missing reservation")
    for n in (a,b):
        request = n.getlip007request(scope,state["info"]["tips"],req.hex())
        require(request["reserved"]==NET+SHARE and request["terms"]==terms.hex(), "Request fields differ")
    script = CScript([OP_RETURN,b"LIP5\x01\x05"+reg+b"\x01"+req+terms+struct.pack("<QQ",NET,SHARE)])
    first = mine(a,script=script)
    wait_for("proposal at B",lambda:b.getbestblockhash()==first.hash)
    bid = hash256(b"LIP5/bundle"+reg+bytes.fromhex(first.hash)[::-1]+struct.pack("<I",1)).hex()
    r.update(request=req.hex(), proposal_height=a.getblockcount(),proposal_hash=first.hash,
             bundle=bid,destination=dest["address"],recipient_script=dest["scriptPubKey"],
             wallet_before=int(w.getbalance()*COIN), scores=[])
    print("Withdrawal proposal",r["proposal_height"],"net",NET,"fee",SHARE,flush=True)
    save(out,r)


def voting(a,b,r,out):
    """Alternate voting nodes in batches. Never submit a block to the other node."""
    reg,bid = r["scope"]["registration"],r["bundle"]
    support = CScript([OP_RETURN,b"LIP5\x01\x06"+bytes.fromhex(reg)+b"\x01"+bytes.fromhex(bid)])
    height = r["proposal_height"]
    require(a.getblockhash(height)==b.getblockhash(height)==r["proposal_hash"],"Proposal not common")
    def compare_score(score, mined):
        require(a.getbestblockhash()==b.getbestblockhash() and a.getblockcount()==height+score, "Vote tip mismatch")
        tip = a.getbestblockhash()
        bundle = a.getlip005bundle(reg,bid,tip)
        require(bundle == b.getlip005bundle(reg,bid,tip), "Vote mismatch")
        approved = check_vote(bundle, height, score)
        for n in (a,b):
            require(registration(n,r["scope"])["authorized"]==(bid if approved else None), "Authorization mismatch")
        r["scores"].append({"height":height+score,"score":score,"authorized":approved,"mined_by":mined,"hash":tip})
        print("MATCH vote",height+score,score,"approved",approved,"from",mined,flush=True)
        save(out,r)
    score = a.getblockcount()-height
    compare_score(score, "start")
    for i,goal in enumerate(VOTE_CHECKPOINTS):
        if goal <= score:
            continue
        producer,peer,name = (b,a,"B") if i%2==0 else (a,b,"A")
        for _ in range(goal-score):
            mine(producer,script=support)
        tip = producer.getbestblockhash()
        wait_for("remote vote "+str(goal),lambda:peer.getbestblockhash()==tip,240)
        compare_score(goal,name)
        score=goal
    r["approved"]={"height":a.getblockcount(),"block":a.getbestblockhash()}
    save(out,r)


def approve(bindir,out,r):
    # Give both nodes headroom for the accelerated vote.
    r["clock"] = max(r["node_mocktime"] + VOTE_CLOCK_STEP, int(time.time()))
    save(out,r)
    with node(bindir,out,r,"A") as a, node(bindir,out,r,"B") as b:
        connect(a,b,r)
        catch_up(a,b,r["scope"],"pre-vote")
        for peer in (a, b):
            check_voting_profile(peer.getlip005info()["parameters"])
        proposal(a,b,r,out)
        voting(a,b,r,out)


def check_payment(a,b,r):
    txid = r["payment"]["txid"]
    scope = r["scope"]
    rows = []
    for n in (a,b):
        tips = n.getlip007info(scope)["tips"]
        req = n.getlip007request(scope,tips,r["request"])
        require(req["phase"] == req["projected"]["phase"] == "paid" and req["reserved"] == 0, "Not paid")
        rows.append(req)
        utxo = n.gettxout(txid,0)
        require(utxo["value"]*COIN == NET and utxo["scriptPubKey"]["hex"]==r["recipient_script"],"Incorrect payout")
        require(n.gettxout(r["new_deposit"],0) is None, "Old treasury still unspent")
    require(rows[0]==rows[1], "Request state differs")
    w=bitcoin_wallet(b,WALLET_B)
    check_owned_payout(w,r["destination"],txid,NET,1)
    require(w.getbalance()*COIN == r["wallet_before"]+NET, "Wallet balance mismatch")


def settle(a,b,r,out):
    scope, bid = r["scope"],r["bundle"]
    require(a.getbestblockhash()==r["approved"]["block"],"Approval tip changed")
    for n in (a,b):
        req = n.getlip007request(scope,n.getlip007info(scope)["tips"],r["request"])
        require(req["projected"]["phase"]=="authorized","Missing authorization")
    side(b,scope,r["programs"]["native"])
    catch_up(b,a,scope,"authorization")
    state = compare(a,b,r,"authorized")
    require(state["accounts"]["receiver"]["reserved"]==NET+SHARE,"Wrong held amount")
    for n in (a,b):
        require(n.getlip007request(scope,state["info"]["tips"],r["request"])["phase"]=="authorized",
                "Uncommitted authorization")
    reg = scope["registration"]
    pay = a.createlip005payout(reg,bid,a.getbestblockhash())
    require(pay==b.createlip005payout(reg,bid,b.getbestblockhash()), "Payout templates differ")
    require(pay["fee"]==SHARE and pay["vaultbalanceafter"]==VAULT+COIN-NET-SHARE and
            pay["vaultinput"]=={"txid":r["new_deposit"],"vout":0},"Wrong payout terms")
    tx = a.decoderawtransaction(pay["hex"])
    require(len(tx["vin"])==1 and len(tx["vout"])==2 and tx["vout"][0]["value"]*COIN==NET,"Output mismatch")
    block = mine(a,payout={"id":reg,"bundle":bid})
    require(len(block.vtx)==2 and block.vtx[1].hash==tx["txid"] and block.vtx[0].vout[0].nValue==50*COIN+SHARE,
            "Wrong settlement transaction")
    wait_for("payout at B",lambda:b.getbestblockhash()==block.hash)
    r["payment"]={"txid":tx["txid"],"block":block.hash,"height":a.getblockcount(),"fee":SHARE,"amount":NET,
                  "wallet_after":r["wallet_before"]+NET,"hex":pay["hex"]}
    save(out,r)
    side(a,scope,r["programs"]["auxpow"])
    catch_up(a,b,scope,"settlement")
    final = compare(a,b,r,"paid")
    check_payment(a,b,r)
    require(final["accounts"]["receiver"]["spendable"]==state["accounts"]["receiver"]["spendable"] and
            final["accounts"]["receiver"]["reserved"]==0, "Unexpected second debit")
    r["settled"] = True
    save(out,r)
    print("B received its payout exactly once",tx["txid"],flush=True)


def mature(a,b,r,out):
    scope=r["scope"]
    fees = {item["block"]["miner"]:(item["block"]["height"],item["fee"]) for item in r["relayed"][:2]}
    boundaries = sorted({h+offset for h,fee in fees.values() for offset in (99,100)})
    current = a.getlip007info(scope)["heights"]["sidechain"]
    r["maturities"]=[]
    for i,goal in enumerate(boundaries):
        src, dst = (a,b) if i%2==0 else (b,a)
        for _ in range(goal-current):
            side(src,scope,r["programs"]["native"])
        catch_up(src,dst,scope,"maturity "+str(goal))
        state = compare(a,b,r,"height_"+str(goal))
        require(state["info"]["heights"]["sidechain"]==goal,"Wrong boundary")
        for name,(height,fee) in fees.items():
            m = state["accounts"][name]
            require((m["spendable"],m["immature"])==((fee,0) if goal>=height+100 else (0,fee)),
                    ("Reward mismatch",goal,name))
        current=goal
        r["maturities"].append(goal)
        save(out,r)
    check_payment(a,b,r)


def payment_run(bindir,out,r):
    with node(bindir,out,r,"A") as a, node(bindir,out,r,"B") as b:
        connect(a,b,r)
        catch_up(a,b,r["scope"],"approved")
        settle(a,b,r,out)
        mature(a,b,r,out)


def offline_verify(bindir,out,r):
    from concurrent.futures import ThreadPoolExecutor
    with node(bindir,out,r,"A",False) as a, node(bindir,out,r,"B",False) as b:
        last = r["checkpoints"][-1]
        state = compare(a,b,r,"offline_restart",connected=False)
        require(all(state[k]==last[k] for k in state if k not in ("name","peers_per_node")),
                "Offline restart changed the state")
        check_payment(a,b,r)
        r["offline_restart"]=True
        save(out,r)
        def verify(n):
            stats = n.gettxoutsetinfo()
            require(n.verifychain(4,0),"Full verification failed")
            return {k:stats[k] for k in ("height","bestblock","txouts","hash_serialized_2")}
        print("Checking both independent UTXO sets and full Litecoin histories",flush=True)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(verify,[a,b]))
        require(results[0]==results[1],"UTXO sets differ")
        r.update(utxos=dict(zip(["A","B"],results)), verifychain={"A":True,"B":True})
        save(out,r)
        print("PASS: independently persisted balances, UTXOs and histories match",flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir",type=Path,required=True)
    parser.add_argument("--source",type=Path,required=True,help="Stopped dual-exit private Signet directory")
    parser.add_argument("--output",type=Path,required=True,help="New isolated directory")
    args = parser.parse_args()
    out = args.output.resolve()
    r = prepare(args.source,out)
    for stage in (bootstrap,live,approve,payment_run,offline_verify):
        stage(args.bindir,out,r)


if __name__ == "__main__":
    main()
