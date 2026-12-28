# Private Signet activation rehearsal

The local `signet-activation` branch combines Signet `fc1412f55` with the LIP005/LIP007 implementation from `7dca8207c`. The integration changes are in the working tree. The two source checkouts are unchanged.

Only legacy Signet with the dedicated challenge `0b4c49503030352d42495038` (a push of `LIP005-BIP8`) enables this experiment. Its challenge is intentionally trivial. Use fresh offline data with wallets and peer networking disabled. Keep existing Core Plus and legacy Signet data separate. The rehearsal uses legacy Signet’s fixed low difficulty, genesis, and 144-block periods. It does not exercise MWEB.

## Deployment

The private deployment uses Litecoin's height-based BIP8 code with bit 6, a start height of 144 and no timeout. The threshold is 108 signals in a completed 144-block period. One complete locked-in period must elapse before the first enforcing block. Neither bit 6 nor a start height is assigned to public networks by this experiment. Regtest retains its fixed-height option.

| Run | Signals at heights 144–287 | Signals at heights 288–431 | First locked-in block | First enforcing block |
| --- | --- | --- | ---: | ---: |
| Normal | 144 | Already locked in | 288 | 432 |
| Delayed | 107 | 108 | 432 | 576 |

The test compares `getdeploymentinfo`, `getlip005info` and `getblocktemplate`. The deployment's `bip8.status` describes the current block. Its `bip8.status_next` and LIP005's `nextactive` describe the next block. On the final locked-in tip the next template already requires `lip005`.

The same test proposal in slot 255 is ignored one block before activation and recorded at activation. The test disconnects and reconnects that block, restarts, and runs `verifychain 4 0`. The resulting registration is only **proposed** with zero votes. Running a LIP007 sidechain requires its separate lifecycle vote of at least 4,033 approvals in the following 8,064 blocks. The BIP8 test stops at this point. The separate LIP007 vote below uses a copy of this data.

## Repeat the rehearsal

The tested Linux binaries and data are in Debian under WSL. From PowerShell, use the following command to run both scenarios again. It creates fresh directories, reports the path and stops the test nodes.

```powershell
wsl.exe -d Debian -- python3 -B /home/allsage/signet-bip8-fc1412f55/srcroot/contrib/signet/rehearse_bip8.py --bindir /home/allsage/signet-bip8-fc1412f55/srcroot/src
```

The WSL source tree is a copy of the tested revision. Changes made subsequently in the Windows checkout require a fresh build. For another local build, run `python3 contrib/signet/rehearse_bip8.py --bindir /path/to/built/src` in a source tree containing the test framework.

## Inspect the saved chains

The saved results are [JSON](build/signet-activation.json) and the [test log](build/signet-activation.log). Both chains are stopped. To start the node at height 432, open Debian with `wsl.exe -d Debian`, then run the following commands. Use `delayed` in place of `normal` for height 576. The dedicated configurations retain the private challenge and disable wallets and peer networking. Use a free loopback RPC port.

```bash
base=/home/allsage/signet-bip8-fc1412f55
bin="$base/srcroot/src"
data="$base/run-02/normal"
args=(-signet "-datadir=$data" -rpcport=49332)
"$bin/litecoind" "${args[@]}" -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -daemonwait
"$bin/litecoin-cli" "${args[@]}" getdeploymentinfo
"$bin/litecoin-cli" "${args[@]}" getlip005info
"$bin/litecoin-cli" "${args[@]}" stop
```

## LIP007 registration vote

The follow-up run used a separate copy of the normal height-432 data. The slot 255 proposal used placeholder genesis and rules values, so the v3 service could never select it. It received no votes and expired at height 8,496. The copy retains the original BIP8 challenge, uses the existing v3 test profile, and disables wallets, network peers and external sidechain connections.

| Litecoin height | Observed result |
| ---: | --- |
| 433 | The node recorded the v3 proposal in slot 7. |
| 4,465 | The registration had 4,032 approvals and remained pending. |
| 4,466 | The registration reached 4,033 approvals and remained pending. |
| 8,496 | It was still pending one block before the deadline. |
| 8,497 | The full 8,064-block vote ended. The registration became active and LIP007 selected its genesis. |
| 8,498 | The first native sidechain block was accepted. The sidechain referenced the Litecoin tip with zero lag. |

After restart, `getlip007info` reported an active, eligible chain at height 1 with `syncing=false`. The Litecoin node passed `verifychain 4 0`. See the [RPC results](build/lip007-registration.json) and [vote log](build/lip007-registration.log).

### Inspect the activated sidechain

From a Debian WSL shell, use the following commands. The saved configuration supplies the registration ID. The last line stops the node.

```bash
base=/home/allsage/signet-bip8-fc1412f55
bin="$base/srcroot/src"
data="$base/vote-01/node"
args=(-signet "-datadir=$data" -rpcport=49333)
scope=$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["scope"]))' "$base/vote-01/registration.json")
"$bin/litecoind" "${args[@]}" -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -daemonwait
"$bin/litecoin-cli" "${args[@]}" getlip007info "$scope"
"$bin/litecoin-cli" "${args[@]}" stop
```

### Repeat the vote

Use a new output directory for each run and leave the source node stopped. The script copies the source before mining. It saves a registration report and the new data directory, then shuts down the node.

```bash
base=/home/allsage/signet-bip8-fc1412f55
python3 -B "$base/srcroot/contrib/signet/rehearse_lip007.py" \
  --bindir "$base/srcroot/src" --source "$base/run-02/normal" \
  --output "$base/vote-$(date +%s)"
```

## Full private Signet peg test

Run [rehearse_peg.py](contrib/signet/rehearse_peg.py) in Debian WSL with the integrated daemon and CLI. It copies the stopped slot 7 data, creates a disposable descriptor wallet in the copy, mines test coins, funds and signs a deposit, requests a withdrawal and mines the full approval sequence. Leave the original node stopped while copying. No wallet or peer connection is required on the original node.

The copy uses a fixed node-only clock 4,500 seconds after the starting block time. Blocks use the template's minimum allowed timestamp. This permits accelerated mining while keeping all confirmation, voting and future-time rules intact. The operating system clock is unchanged. Keep this test data offline.

With the default zero sidechain fee, the test locks 10.01 test LTC and pays the initial 0.0001 LTC network fee separately. The withdrawal reserves all 10.01, split into 10 LTC for a fresh wallet address and 0.01 LTC for the Litecoin payout miner. The sidechain transaction specifies zero fee for a full vault drain. The wallet both sends the deposit and receives the payout.

Use a new output path for each run. The output contains a test wallet. Keep it outside version control.

```bash
base=/home/allsage/signet-bip8-fc1412f55
python3 -B "$base/srcroot/contrib/signet/rehearse_peg.py" \
  --bindir "$base/srcroot/src" --source "$base/vote-01" \
  --output "$base/peg-$(date +%s)"
```

### Zero-fee result

The copied chain began at Litecoin height 8,498 and sidechain height 1. A wallet-funded deposit at block 8,600 remained pending at 23 confirmations and was spendable at 24. The wallet signed a withdrawal for its full balance. Block 8,624 proposed the bundle.

| Litecoin block | Result |
| ---: | --- |
| 61,223 | The bundle reached 52,599 votes and was still pending. |
| 61,224 | Vote 52,600 authorized the payout. |
| 61,225 | The payout spent the vault output, paid exactly 10 LTC to the wallet and added 0.01 LTC to the miner’s coinbase. |

Disconnecting the payout restored the 10.01 LTC vault and reservation. Reconnecting credited the wallet exactly once. After restart the sidechain tip was at height 6 with zero lag, the request was paid and the vault and sidechain account were empty. The initial 50 LTC test wallet ended at 49.9899 LTC. Level-4 verification covered 61,225 blocks and 61,227 transactions.

The run used `$base/peg-01`. See the [report in litoshis](build/peg-roundtrip.json) and [progress log](build/peg-roundtrip.log).

### Repeat with a nonzero LIP007 fee

Pass the fee in litoshis. The script adds it to the deposit and keeps the withdrawal amount and the Litecoin payout fee fixed. It uses distinct sidechain accounts for the sender, the miner of the withdrawal request and the miner of the empty blocks.

```bash
base=/home/allsage/signet-bip8-fc1412f55
python3 -B "$base/srcroot/contrib/signet/rehearse_peg.py" \
  --bindir "$base/srcroot/src" --source "$base/vote-01" \
  --output "$base/peg-fee-$(date +%s)" --sidechain-fee 25000
```

In `$base/peg-fee-01`, the 10.01025 test LTC deposit became spendable after 24 confirmations. The request reserved 10.01 LTC. Its signed fee, the mining job, the block header and the sender's fee debit all agreed on 25,000 litoshis. The miner named in sidechain block 4 received all 25,000 as an immature reward. The reward was still locked at height 103 and fully spendable at 104. The empty-block miner received zero.

After 52,600 votes, Litecoin block 61,225 paid 10 test LTC to the wallet and 0.01 LTC to the Litecoin payout miner. The vault retained exactly 0.00025 LTC to back the sidechain miner's reward. The wallet paid the initial 0.0001 LTC deposit transaction fee separately. The payout appeared once and the miner kept the full reward across a payout disconnect, reconnect and node restart. Full level-4 verification passed.

See the [fee report in litoshis](build/peg-fee-roundtrip.json) and [progress log](build/peg-fee-roundtrip.log).

## Spend and withdraw the miner reward

Run [rehearse_reward.py](contrib/signet/rehearse_reward.py) with the stopped 25,000-litoshi fee run as the source. The script copies the offline node and test wallet into a new directory. Keep both data directories outside version control. The copied node advances its own test clock by 8,800 seconds to accommodate a second full vote.

```bash
base=/home/allsage/signet-bip8-fc1412f55
python3 -B "$base/srcroot/contrib/signet/rehearse_reward.py" \
  --bindir "$base/srcroot/src" --source "$base/peg-fee-01" \
  --output "$base/reward-$(date +%s)"
```

The run in `$base/reward-01` began with the original miner's 25,000-litoshi reward and its single backing output. Each sidechain transaction in this run had zero fee. Two distinct keys in the disposable wallet controlled the miner and the transfer recipient.

| Chain | Height | Result |
| --- | ---: | --- |
| LIP007 | 107 | The miner sent all 25,000 litoshis to an empty account. |
| LIP007 | 108 | The recipient signed a transfer returning the full balance. |
| LIP007 | 109 | The miner signed the withdrawal and reserved 25,000 litoshis. |
| Litecoin | 61,226 | The miner's withdrawal bundle was proposed. |
| Litecoin | 113,826 | Vote 52,600 authorized the bundle. |
| Litecoin | 113,827 | The single vault input paid 24,000 litoshis to a fresh wallet address and 1,000 to the Litecoin miner. No vault balance remained. |
| Litecoin | 113,828 | A separate transaction spent only the payout. It sent 22,000 litoshis to another wallet address and paid a 2,000-litoshi Litecoin transaction fee. |

Disconnecting and reconnecting the payout restored the reservation and then settled it once. The miner's sidechain balance and the vault were both zero after restart. Full level-4 verification passed. See the [report in litoshis](build/reward-exit.json) and [progress log](build/reward-exit.log).

## AuxPoW fee test

Run [rehearse_auxpow.py](contrib/signet/rehearse_auxpow.py) with the stopped slot 7 snapshot. It creates a separate offline node and a disposable test wallet. Use a new output directory outside version control.

```bash
base=/home/allsage/signet-bip8-fc1412f55
python3 -B "$base/srcroot/contrib/signet/rehearse_auxpow.py" \
  --bindir "$base/srcroot/src" --source "$base/vote-01" \
  --output "$base/auxpow-$(date +%s)"
```

The run in `$base/auxpow-01` funded two distinct senders from one 1 LTC test deposit. Their signed transfers paid 10,000 and 15,000 litoshis. AuxPoW block 4 credited their full sum of 25,000 litoshis to a separate miner. Litecoin block 8,624 contained the matching commitment and collected its own 4,000-litoshi transaction fee. Both chains accepted the same parent work. Submitting the proof again returned `duplicate` and left balances unchanged.

A different miner earned zero across the next 100 empty AuxPoW blocks. At sidechain height 103 the original reward was still immature. At 104 all 25,000 litoshis were spendable. Native block 105 advanced the reference to Litecoin height 8,724. The miner signed a transfer of the full reward without submitting it. The vault still backed exactly 1 test LTC across all accounts. A restart preserved balances and level-4 Litecoin verification passed.

See the [report with serialized proof and balances](build/auxpow-fees.json) and [progress log](build/auxpow-fees.log).

### Spend and withdraw the matured AuxPoW fees

Use the stopped AuxPoW run as the source for [rehearse_reward.py](contrib/signet/rehearse_reward.py). The test copies the offline wallet and node. It leaves the original fee run stopped. Keep the new directory outside version control.

```bash
base=/home/allsage/signet-bip8-fc1412f55
python3 -B "$base/srcroot/contrib/signet/rehearse_reward.py" \
  --bindir "$base/srcroot/src" --source "$base/auxpow-01" \
  --output "$base/aux-exit-$(date +%s)"
```

In `$base/aux-exit-02`, the original AuxPoW miner transferred all 25,000 litoshis to a fresh account at height 106. That account returned the balance at 107. The miner signed a withdrawal reserving the entire reward at 108. All three actions used merged mining and zero new sidechain fees. A different key in the same disposable test wallet controlled the transfer recipient.

| Litecoin height | Result |
| ---: | --- |
| 8,727 | The Litecoin parent committed to the sidechain withdrawal request. |
| 8,728 | The proposal entered the vote. |
| 61,327 | The bundle was still pending with 52,599 votes. |
| 61,328 | Vote 52,600 authorized the withdrawal. |
| 61,329 | The vault paid 24,000 litoshis to a fresh wallet address and 1,000 to the Litecoin miner. The replacement vault retained 99,975,000 litoshis. |
| 61,330 | A separate wallet transaction spent the payout alone, sending 22,000 litoshis to another wallet address and paying 2,000 in transaction fees. |

The original Litecoin parent coinbase remained unspent. The three other funded accounts kept their balances of 58,990,000, 37,985,000 and 3,000,000 litoshis, exactly matching the new vault. Payout rollback restored the prior vault and reservation. Reconnection paid once. Restart and full level-4 Litecoin verification passed.

See the [withdrawal report](build/auxpow-exit.json) and [progress log](build/auxpow-exit.log).

## Alternate native PoW and AuxPoW

Run [rehearse_alternating.py](contrib/signet/rehearse_alternating.py) on a fresh copy of the stopped slot 7 registration. Keep the new offline node and its disposable wallet outside version control.

```bash
base=/home/allsage/signet-bip8-fc1412f55
python3 -B "$base/srcroot/contrib/signet/rehearse_alternating.py" \
  --bindir "$base/srcroot/src" --source "$base/vote-01" \
  --output "$base/alternating-$(date +%s)"
```

The run in `$base/alternating-01` began with the native block at height 1. Heights 2 through 223 alternated between AuxPoW on even heights and native PoW on odd heights. A 1 test LTC deposit and a zero-fee split funded two senders. Each block at heights 4 through 123 included two signed transfers. The fee ranges differed by mode. The remaining 100 blocks were empty and earned zero.

| Miner | Fee-paying blocks | Signed transfers | Fees debited in litoshis | Mature credit in litoshis |
| --- | ---: | ---: | ---: | ---: |
| Native PoW | 60 | 120 | 600,000 | 600,000 |
| AuxPoW | 60 | 120 | 1,200,000 | 1,200,000 |

The test compared each miner's spendable and immature balances at every height. Each credit matured exactly 100 sidechain blocks after inclusion. Both modes quoted the same targets, including at the difficulty changes at 121 and 181. Retrying blocks 4, 5, 120 and 121 produced no additional credit. Each miner signed a transfer of its full balance without submitting it. After restart, all 111 merged parents remained on the Litecoin chain, the sidechain had zero lag and level-4 verification passed across 8,734 Litecoin blocks.

See the [per-block proofs and account balances](build/alternating-fees.json) and [progress log](build/alternating-fees.log).

### Spend and withdraw both alternating miners' rewards

Use the stopped alternating run as the source for [rehearse_both_exits.py](contrib/signet/rehearse_both_exits.py). The new offline copy contains the original test wallet and creates two separate empty Litecoin wallets for the payouts. Keep the data directories outside version control.

```bash
base=/home/allsage/signet-bip8-fc1412f55
python3 -B "$base/srcroot/contrib/signet/rehearse_both_exits.py" \
  --bindir "$base/srcroot/src" --source "$base/alternating-01" \
  --output "$base/both-exits-$(date +%s)"
```

In `$base/both-exits-01` each original miner sent its full matured fee balance to a fresh account. Each receiving wallet signed the return transfer. The two miners then signed separate withdrawals. All six actions confirmed in alternating AuxPoW and native blocks at heights 224 through 229 with no new sidechain fees.

The two requests shared one withdrawal bundle at Litecoin height 8,738. Block 61,337 left the bundle pending at 52,599 votes. Block 61,338 authorized it at 52,600. A single transaction in block 61,339 paid both destinations, with a third output retaining 98,200,000 litoshis for the three other funded accounts.

| Miner | Mature reward | Withdrawal fee share | Litecoin payout | Separate spend fee | New output |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native PoW | 600,000 | 1,000 | 599,000 | 2,000 | 597,000 |
| AuxPoW | 1,200,000 | 1,000 | 1,199,000 | 2,000 | 1,197,000 |

Amounts are in litoshis. Block 61,340 confirmed two separate Litecoin transactions. Each wallet used only its own payout as input and paid a fresh address in that wallet. Payout rollback restored both reservations and the full treasury. Reconnection credited each wallet once. Restart and full level-4 verification passed.

The log includes an initial test error during rollback. The disconnected payout reentered the mempool and hid the restored treasury from the default `gettxout` view. The test now queries the confirmed UTXO set with `include_mempool=false`. The resumed run checked that the 1 LTC treasury and both reservations were restored, repeated the disconnect and reconnect, and verified both spends.

See the [withdrawal report](build/both-exits.json) and [progress log](build/both-exits.log).

## Two-node synchronization on private Signet

Node A used a copy of the stopped dual-exit rehearsal. Node B started at genesis with only a configuration file and no wallet. Each daemon ran a separate LIP007 instance with its own data directory. Both protocols used explicit IPv4 loopback connections on a single WSL host.

B synchronized 61,340 Litecoin blocks and 232 LIP007 blocks, including both previous miner withdrawals and the transactions spending those outputs. After B created its own wallet, the nodes relayed Litecoin transactions and signed LIP007 transfers in both directions. They agreed that the new 1 LTC deposit was pending at 23 confirmations and spendable at 24. B then went offline while A added three Litecoin blocks and two LIP007 blocks. B caught up after restarting.

Both nodes agreed at 16 vote checkpoints. The withdrawal remained pending at 52,599 votes. The next vote authorized it. Both produced identical payout templates and B received 0.1 LTC once in Litecoin block 113,971. The fee was 0.0001 LTC, leaving 1.8819 LTC in the vault. B's native reward of 12,000 litoshis matured at sidechain height 335 and A's AuxPoW reward of 8,000 matured at 336.

The 14 state comparisons included both tips, Litecoin chainwork, the next LIP007 parent and target in each mining mode, the vault outpoint and account balances. The LIP007 RPC did not provide an independent cumulative-work value. Both nodes restarted with networking disabled, matched their saved state at heights 113,971 and 336 with zero lag, returned identical UTXO digests and passed `verifychain 4 0`.

The [report](build/two-node-sync.json) and [log](build/two-node-sync.log) cover the stages of [the rehearsal](contrib/signet/rehearse_sync.py). The run executed the stages in sequence while the script was being assembled. The combined entry point is shown below. It requires the original stopped snapshot and a fresh output directory. The fixed node clocks are specific to this snapshot. The relay stage uses the host clock, so check the snapshot timestamps before rerunning at a later date.

```sh
base=/home/allsage/signet-bip8-fc1412f55
python3 -B "$base/srcroot/contrib/signet/rehearse_sync.py" \
  --bindir "$base/srcroot/src" --source "$base/both-exits-01" \
  --output "$base/sync-$(date +%s)"
```
