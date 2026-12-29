# Private Signet activation rehearsal

The `signet-activation` branch integrates Signet `fc1412f55` with the Drivechain implementation in `mainnet-prep` at `8c5f6fb23`. The private experiment uses the updated LIP007 v3 test profile. Public activation stays disabled.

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

Start in a fresh build of this branch on Linux or Debian under WSL. Enable the SQLite wallet and Python test framework. Run the commands below from the source root in the same Bash session. The scripts use temporary test data and stop each node before handing its history to the next step.

```bash
bin="$PWD/src"
base=$(mktemp -d)
python3 -B contrib/signet/rehearse_bip8.py --bindir "$bin" --output "$base/bip8"
```

Start with fresh private data. The updated withdrawal rule changes the v3 rules hash and LIP007 genesis. Do not reuse a previous registration, wallet snapshot or sidechain journal for this rehearsal. The versionbits snapshot includes the deployment parameters and the journal path includes a schedule digest. The normal and delayed runs use a private clock three hours behind the host to accommodate the accelerated vote before live relay.

## Inspect the saved chains

Read `$base/bip8/results.json` for both activation paths. Optionally inspect the stopped normal node at height 432 with the following commands. Use `delayed` in place of `normal` for height 576. The dedicated configurations retain the private challenge and disable wallets and peer networking. Use a free loopback RPC port.

```bash
data="$base/bip8/normal"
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

After restart, `getlip007info` reported an active, eligible chain at height 1 with `syncing=false`. The Litecoin node passed `verifychain 4 0`. See `$base/vote/registration.json` for the vote and restart results.

### Repeat the vote

Use a new output directory for each run and leave the source node stopped. The script copies the source before mining. It saves a registration report and the new data directory, then shuts down the node.

```bash
python3 -B "contrib/signet/rehearse_lip007.py" \
  --bindir "$bin" --source "$base/bip8/normal" \
  --output "$base/vote"
```

### Inspect the activated sidechain

Optionally inspect the stopped registration node. Wait for shutdown to finish before copying its data. The saved configuration supplies the registration ID. The last line stops the node.

```bash
data="$base/vote/node"
args=(-signet "-datadir=$data" -rpcport=49333)
scope=$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["scope"]))' "$base/vote/registration.json")
"$bin/litecoind" "${args[@]}" -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -daemonwait
"$bin/litecoin-cli" "${args[@]}" getlip007info "$scope"
"$bin/litecoin-cli" "${args[@]}" stop
```

## Full private Signet peg test

Withdrawal voting starts in the block after the bundle proposal. Authorization requires a score of 34,560 in a 46,080-block window (75%). With uninterrupted support that takes about 60 days at Litecoin’s target spacing. The full window spans about 80 days. The scripts check that 23,040 votes (half the window) and 34,559 votes both leave the bundle pending. Payouts are eligible in the next 8,064 blocks after authorization. These rules are separate from BIP8 signaling and the 4,033-of-8,064 registration vote.

Run [rehearse_peg.py](contrib/signet/rehearse_peg.py) in Debian WSL with the integrated daemon and CLI. It copies the stopped slot 7 data, creates a disposable descriptor wallet in the copy, mines test coins, funds and signs a deposit, requests a withdrawal and mines the full approval sequence. Leave the original node stopped while copying. No wallet or peer connection is required on the original node.

The copy uses a fixed node-only clock 4,500 seconds after the starting block time. Blocks use the template's minimum allowed timestamp. This permits accelerated mining while keeping all confirmation, voting and future-time rules intact. The operating system clock is unchanged. Keep this test data offline.

With the default zero sidechain fee, the test locks 10.01 test LTC and pays the initial 0.0001 LTC network fee separately. The withdrawal reserves all 10.01, split into 10 LTC for a fresh wallet address and 0.01 LTC for the Litecoin payout miner. The sidechain transaction specifies zero fee for a full vault drain. The wallet both sends the deposit and receives the payout.

Use a new output path for each run. The output contains a test wallet. Keep it outside version control.

```bash
python3 -B "contrib/signet/rehearse_peg.py" \
  --bindir "$bin" --source "$base/vote" \
  --output "$base/peg"
```

### Zero-fee result

The copied chain began at Litecoin height 8,498 and sidechain height 1. A wallet-funded deposit at block 8,600 remained pending at 23 confirmations and was spendable at 24. The wallet signed a withdrawal for its full balance. Block 8,624 proposed the bundle.

| Litecoin block | Result |
| ---: | --- |
| 43,183 | The bundle reached 34,559 votes and was still pending. |
| 43,184 | Vote 34,560 authorized the payout. |
| 43,185 | The payout spent the vault output, paid exactly 10 LTC to the wallet and added 0.01 LTC to the miner’s coinbase. |

Disconnecting the payout restored the 10.01 LTC vault and reservation. Reconnecting credited the wallet exactly once. After restart the sidechain tip was at height 6 with zero lag, the request was paid and the vault and sidechain account were empty. The initial 50 LTC test wallet ended at 49.9899 LTC. Level-4 verification covered 43,185 blocks and 43,187 transactions.

The run used `$base/peg`. See `$base/peg/report.json` for the recorded results.

### Repeat with a nonzero LIP007 fee

Pass the fee in litoshis. The script adds it to the deposit and keeps the withdrawal amount and the Litecoin payout fee fixed. It uses distinct sidechain accounts for the sender, the miner of the withdrawal request and the miner of the empty blocks.

```bash
python3 -B "contrib/signet/rehearse_peg.py" \
  --bindir "$bin" --source "$base/vote" \
  --output "$base/peg-fee" --sidechain-fee 25000
```

In `$base/peg-fee`, the 10.01025 test LTC deposit became spendable after 24 confirmations. The request reserved 10.01 LTC. Its signed fee, the mining job, the block header and the sender's fee debit all agreed on 25,000 litoshis. The miner named in sidechain block 4 received all 25,000 as an immature reward. The reward was still locked at height 103 and fully spendable at 104. The empty-block miner received zero.

After 34,560 votes, Litecoin block 43,185 paid 10 test LTC to the wallet and 0.01 LTC to the Litecoin payout miner. The vault retained exactly 0.00025 LTC to back the sidechain miner's reward. The wallet paid the initial 0.0001 LTC deposit transaction fee separately. The payout appeared once and the miner kept the full reward across a payout disconnect, reconnect and node restart. Full level-4 verification passed.

See `$base/peg-fee/report.json` for the recorded results.

## Spend and withdraw the miner reward

Run [rehearse_reward.py](contrib/signet/rehearse_reward.py) with the stopped 25,000-litoshi fee run as the source. The script copies the offline node and test wallet into a new directory. Keep both data directories outside version control. The copied node advances its own test clock by 5,820 seconds to accommodate a second full vote.

```bash
python3 -B "contrib/signet/rehearse_reward.py" \
  --bindir "$bin" --source "$base/peg-fee" \
  --output "$base/reward"
```

The run in `$base/reward` began with the original miner's 25,000-litoshi reward and its single backing output. Each sidechain transaction in this run had zero fee. Two distinct keys in the disposable wallet controlled the miner and the transfer recipient.

| Chain | Height | Result |
| --- | ---: | --- |
| LIP007 | 107 | The miner sent all 25,000 litoshis to an empty account. |
| LIP007 | 108 | The recipient signed a transfer returning the full balance. |
| LIP007 | 109 | The miner signed the withdrawal and reserved 25,000 litoshis. |
| Litecoin | 43,186 | The miner's withdrawal bundle was proposed. |
| Litecoin | 77,746 | Vote 34,560 authorized the bundle. |
| Litecoin | 77,747 | The single vault input paid 24,000 litoshis to a fresh wallet address and 1,000 to the Litecoin miner. No vault balance remained. |
| Litecoin | 77,748 | A separate transaction spent only the payout. It sent 22,000 litoshis to another wallet address and paid a 2,000-litoshi Litecoin transaction fee. |

Disconnecting and reconnecting the payout restored the reservation and then settled it once. The miner's sidechain balance and the vault were both zero after restart. Full level-4 verification passed. See `$base/reward/report.json` for the recorded results.

## AuxPoW fee test

Run [rehearse_auxpow.py](contrib/signet/rehearse_auxpow.py) with the stopped slot 7 snapshot. It creates a separate offline node and a disposable test wallet. Use a new output directory outside version control.

```bash
python3 -B "contrib/signet/rehearse_auxpow.py" \
  --bindir "$bin" --source "$base/vote" \
  --output "$base/auxpow"
```

The run in `$base/auxpow` funded two distinct senders from one 1 LTC test deposit. Their signed transfers paid 10,000 and 15,000 litoshis. AuxPoW block 4 credited their full sum of 25,000 litoshis to a separate miner. Litecoin block 8,624 contained the matching commitment and collected its own 4,000-litoshi transaction fee. Both chains accepted the same parent work. Submitting the proof again returned `duplicate` and left balances unchanged.

A different miner earned zero across the next 100 empty AuxPoW blocks. At sidechain height 103 the original reward was still immature. At 104 all 25,000 litoshis were spendable. Native block 105 advanced the reference to Litecoin height 8,724. The miner signed a transfer of the full reward without submitting it. The vault still backed exactly 1 test LTC across all accounts. A restart preserved balances and level-4 Litecoin verification passed.

See `$base/auxpow/report.json` for the recorded results.

### Spend and withdraw the matured AuxPoW fees

Use the stopped AuxPoW run as the source for [rehearse_reward.py](contrib/signet/rehearse_reward.py). The test copies the offline wallet and node. It leaves the original fee run stopped. Keep the new directory outside version control.

```bash
python3 -B "contrib/signet/rehearse_reward.py" \
  --bindir "$bin" --source "$base/auxpow" \
  --output "$base/aux-exit"
```

In `$base/aux-exit`, the original AuxPoW miner transferred all 25,000 litoshis to a fresh account at height 106. That account returned the balance at 107. The miner signed a withdrawal reserving the entire reward at 108. All three actions used merged mining and zero new sidechain fees. A different key in the same disposable test wallet controlled the transfer recipient.

| Litecoin height | Result |
| ---: | --- |
| 8,727 | The Litecoin parent committed to the sidechain withdrawal request. |
| 8,728 | The proposal entered the vote. |
| 43,287 | The bundle was still pending with 34,559 votes. |
| 43,288 | Vote 34,560 authorized the withdrawal. |
| 43,289 | The vault paid 24,000 litoshis to a fresh wallet address and 1,000 to the Litecoin miner. The replacement vault retained 99,975,000 litoshis. |
| 43,290 | A separate wallet transaction spent the payout alone, sending 22,000 litoshis to another wallet address and paying 2,000 in transaction fees. |

The original Litecoin parent coinbase remained unspent. The three other funded accounts kept their balances of 58,990,000, 37,985,000 and 3,000,000 litoshis, exactly matching the new vault. Payout rollback restored the prior vault and reservation. Reconnection paid once. Restart and full level-4 Litecoin verification passed.

See `$base/aux-exit/report.json` for the recorded results.

## Alternate native PoW and AuxPoW

Run [rehearse_alternating.py](contrib/signet/rehearse_alternating.py) on a fresh copy of the stopped slot 7 registration. Keep the new offline node and its disposable wallet outside version control.

```bash
python3 -B "contrib/signet/rehearse_alternating.py" \
  --bindir "$bin" --source "$base/vote" \
  --output "$base/alternating"
```

The run in `$base/alternating` began with the native block at height 1. Heights 2 through 223 alternated between AuxPoW on even heights and native PoW on odd heights. A 1 test LTC deposit and a zero-fee split funded two senders. Each block at heights 4 through 123 included two signed transfers. The fee ranges differed by mode. The remaining 100 blocks were empty and earned zero.

| Miner | Fee-paying blocks | Signed transfers | Fees debited in litoshis | Mature credit in litoshis |
| --- | ---: | ---: | ---: | ---: |
| Native PoW | 60 | 120 | 600,000 | 600,000 |
| AuxPoW | 60 | 120 | 1,200,000 | 1,200,000 |

The test compared each miner's spendable and immature balances at every height. Each credit matured exactly 100 sidechain blocks after inclusion. Both modes quoted the same targets, including at the difficulty changes at 121 and 181. Retrying blocks 4, 5, 120 and 121 produced no additional credit. Each miner signed a transfer of its full balance without submitting it. After restart, all 111 merged parents remained on the Litecoin chain, the sidechain had zero lag and level-4 verification passed across 8,734 Litecoin blocks.

See `$base/alternating/report.json` for the recorded results.

### Spend and withdraw both alternating miners' rewards

Use the stopped alternating run as the source for [rehearse_both_exits.py](contrib/signet/rehearse_both_exits.py). The new offline copy contains the original test wallet and creates two separate empty Litecoin wallets for the payouts. Keep the data directories outside version control.

```bash
python3 -B "contrib/signet/rehearse_both_exits.py" \
  --bindir "$bin" --source "$base/alternating" \
  --output "$base/both-exits"
```

In `$base/both-exits` each original miner sent its full matured fee balance to a fresh account. Each receiving wallet signed the return transfer. The two miners then signed separate withdrawals. All six actions confirmed in alternating AuxPoW and native blocks at heights 224 through 229 with no new sidechain fees.

The two requests shared one withdrawal bundle at Litecoin height 8,738. Block 43,297 left the bundle pending at 34,559 votes. Block 43,298 authorized it at 34,560. A single transaction in block 43,299 paid both destinations, with a third output retaining 98,200,000 litoshis for the three other funded accounts.

| Miner | Mature reward | Withdrawal fee share | Litecoin payout | Separate spend fee | New output |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native PoW | 600,000 | 1,000 | 599,000 | 2,000 | 597,000 |
| AuxPoW | 1,200,000 | 1,000 | 1,199,000 | 2,000 | 1,197,000 |

Amounts are in litoshis. Block 43,300 confirmed two separate Litecoin transactions. Each wallet used only its own payout as input and paid a fresh address in that wallet. Payout rollback restored both reservations and the full treasury. Reconnection credited each wallet once. Restart and full level-4 verification passed.

During rollback the disconnected payout can reenter the mempool. The test uses `gettxout` with `include_mempool=false` to check that disconnecting restores the confirmed 1 LTC treasury and both reservations.

See `$base/both-exits/report.json` for the recorded results.

## Two-node synchronization on private Signet

Node A used a copy of the stopped dual-exit rehearsal. Node B started at genesis with only a configuration file and no wallet. Each daemon ran a separate LIP007 instance with its own data directory. Both protocols used explicit IPv4 loopback connections on a single WSL host.

B synchronized 43,300 Litecoin blocks and 232 LIP007 blocks, including both previous miner withdrawals and the transactions spending those outputs. After B created its own wallet, the nodes relayed Litecoin transactions and signed LIP007 transfers in both directions. They agreed that the new 1 LTC deposit was pending at 23 confirmations and spendable at 24. B then went offline while A added three Litecoin blocks and two LIP007 blocks. B caught up after restarting.

Both nodes agreed at 13 vote checkpoints, including the initial score of zero. The withdrawal remained pending at 34,559 votes. The next vote authorized it. Both produced identical payout templates and B received 0.1 LTC once in Litecoin block 77,891. The fee was 0.0001 LTC, leaving 1.8819 LTC in the vault. B's native reward of 12,000 litoshis matured at sidechain height 335 and A's AuxPoW reward of 8,000 matured at 336.

The 14 state comparisons included both tips, Litecoin chainwork, the next LIP007 parent and target in each mining mode, the vault outpoint and account balances. The LIP007 RPC did not provide an independent cumulative-work value. Both nodes restarted with networking disabled, matched their saved state at heights 77,891 and 336 with zero lag, returned identical UTXO digests and passed `verifychain 4 0`.

Run [the synchronization rehearsal](contrib/signet/rehearse_sync.py) on the stopped dual-exit directory from this run. It reads the saved test clock, switches to host time for live relay and advances the test clock for the next accelerated vote. Check `$base/sync/report.json` for the synchronized checkpoints and both UTXO digests.

```sh
python3 -B "contrib/signet/rehearse_sync.py" \
  --bindir "$bin" --source "$base/both-exits" \
  --output "$base/sync"
```

## LiteDrive EVM in slot 8

Use [rehearse_evm.py](contrib/signet/rehearse_evm.py) with the separate
`test/evm_signet_rehearsal` executable from `litedrive-core`. Start with the
stopped `$base/vote` from the LIP007 registration run above. The script
copies it and creates its own wallet. Keep the source node stopped and use
a new output directory for each run. The EVM test process runs locally
without peer connections. The lifecycle run restarts both processes.

Build both helpers from the same LiteDrive Core checkout. The history reader
and vault replay must require a score of 34,560 in 46,080 Litecoin blocks.
The [DRIVE schedule](contrib/signet/evm_issuance.py) applies only to the
slot 8 EVM profile. The LTC vault stays backed one-for-one.

The premine is 3,750,000,000 DRIVE. The first 3,000,000 paying blocks earn
2,500 DRIVE each. The subsidy then halves every 3,000,000 blocks to 1,250,
625 and finally 312.5 DRIVE. The last rate continues while the slot is open.
Miners receive all transaction fees and the entire subsidy, with no foundation
share. Subsidies mature after 100 EVM blocks. Closing the slot stops new
issuance while previously earned rewards continue to mature.

The private chain exercises the first reward period. The offline checks cover
the later halving boundaries and the permanent rate.

Set `ld` to the configured LiteDrive build root. Follow the instructions
in its `doc/evm-drivechain.md` for compiling VaultedLTC into
`$base/vault.hex` with the pinned compiler. From the Litecoin source root run

```bash
make -C "$ld/src" test/evm_signet_rehearsal test/litedrived_bip8
python3 -B contrib/signet/test_evm_issuance.py
"$ld/src/test/evm_signet_rehearsal" --test-fee-accounting
python3 -B contrib/signet/rehearse_evm.py \
  --bindir "$bin" --source "$base/vote" --output "$base/evm" \
  --evm-binary "$ld/src/test/evm_signet_rehearsal" --runtime "$base/vault.hex"
```

The hidden `dumplip005history` RPC is restricted to this legacy private
BIP8 Signet. It requires the origin block, the registration decision and
retained block and undo data through the requested tip. It replays the
decision and subsequent blocks, compares the reconstructed state with
chainstate and replaces `lip005-<registration>.jsonl` under the copy's
Signet data directory. The EVM process checks the registration and live
event pages against that local file. Both processes need the same filesystem.

Slot 8 uses DRIVE for native rewards and gas. Its token represents LTC in
litoshis. The test mines AuxPoW shares against the EVM target using the
private Litecoin tip as parent. The shares do not become Litecoin blocks.
The slot 7 service stays on its original v3 block and its vault stays empty.

Check `$base/evm/report.json` for these milestones. Heights apply when
starting from the height-8,498 slot 7 snapshot above.

| Litecoin height | Expected result |
| ---: | --- |
| 8,499 | The EVM registration proposal occupies slot 8. |
| 16,563 | Slot 8 activates after the full 8,064-block window with 4,033 approvals. |
| 16,665 | The slot 8 vault receives 10.01 test LTC. |
| 16,687 | The deposit has 23 confirmations and the EVM token supply is zero. |
| 16,688 | At 24 confirmations, a signed claim credits 10.01 LTC. A signed withdrawal then reserves it. Both operations use matured DRIVE rewards for gas. |

The deposit rollback check can advance the parent by one block while
synchronizing its headers. Use `proposal_height` in the report as the
reference for the remaining milestones.

| Blocks after proposal | Expected result |
| ---: | --- |
| 1 | A second 10.01 LTC deposit increases the treasury to 20.02 LTC. |
| 34,559 | The withdrawal is still pending. |
| 34,560 | The original bundle gains authorization. |
| 42,624 | The script tests unused expiry, reverses it and pays at the last eligible block. The miner receives 0.01 LTC, the wallet receives 10 LTC and 10.01 LTC remains in the vault. |

Disconnecting the payout must restore the authorization and reservation.
The script records the block and header heights in `after_reconsider`,
restarts Litecoin at the same payout hash and checks that headers and
blocks agree before replaying the EVM. Reconnection must reproduce the
same EVM block and state root, with one wallet credit. The lifecycle
run also checks a second withdrawal during retirement, closure, slot reuse
and rollback. It finishes with `verifychain 4 0`.

For the other EVM cases, repeat the command with a new output directory
and pass `--scenario` with one of `conditional`, `owners`, `retry`, `reorg`,
`recovery`, `sync` or `fixture-sync`. A zero-score rival still has time to
win at age 11,520. After one more block without support it cannot reach
34,560. The owner test checks that only the losing bundle’s exclusive
reservation is released and the shared request stays covered.

### Standalone EVM daemon

[rehearse_evm_daemon.py](contrib/signet/rehearse_evm_daemon.py) uses
the same DRIVE schedule. It mines 101 blocks before attaching Litecoin,
continues mining through the registration vote and checks the claim,
balances, transaction fees, rollback and restart.

```bash
python3 -B contrib/signet/rehearse_evm_daemon.py \
  --bindir "$bin" --source "$base/vote" --output "$base/evm-daemon" \
  --evm-binary "$ld/src/test/litedrived_bip8" --runtime "$base/vault.hex"
```
