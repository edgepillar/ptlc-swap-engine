# Swap engine MVP plan

Status: **delivered**. The decisions below were approved on 2026-12-09. Milestones M0 to M5 were merged on 2026-12-10, in pull requests #39 to #52.

The scope is local development networks only: a go-zenon devnet and Bitcoin Core regtest, with synthetic keys. Mainnet, real funds and production key custody stay out of scope until an independent review. The core library still records application use as NO-GO.

## Goal

Two separate `ptlc-swap` processes, Alice and Bob, complete four scenarios without manual steps. Each process has its own keys, journal and chain clients.

1. v1a NoM to NoM settlement.
2. v1b NoM to Bitcoin settlement.
3. Timeout: each creator reclaims or refunds its own leg.
4. Crash: a SIGKILL at any journaled step, followed by a restart, still ends in settlement or refund.

One command per profile (`make demo-v1a`, `make demo-v1b`) runs the scenario on a fresh local network.

## Ground rules

- **No new evidence artifacts.** Add no new `evidence/*.json`, no new `*_REVIEW.md` and no new `ptlc-review` subcommands. Test results go to CI logs and workflow artifacts.
- **One component per PR.** Each pull request delivers one working component with its tests.
- **Synthetic keys only.** At startup the engine refuses any NoM chain identifier or Bitcoin network that its configuration does not mark as a local development network.
- **GPL boundary.** go-zenon is used through JSON-RPC and container images only. Its sources describe expected behavior, but no code is copied, including from `test/e2e/driver.go`. Byte parity is checked against fixtures produced by running upstream tools.

## What exists and what is missing

This table describes the repository when the plan was written. The Phase 1 pieces it names now live in release `phase1-archive-v1`: `RecoveryJournal`, `funding.rs`, `exchange`, `local_http.rs`, `devnet/` and the review code. The engine did not reuse the recovery journal. Each session has its own journal (`session::journal`), and only the Bitcoin spend checks in `src/bitcoin` remain in use.

| Need | Existing piece | Gap |
| --- | --- | --- |
| Adaptor signatures | Core `signing::SigningKey::pre_sign`, `PreSignature::verify`, `complete` and `extract` | None |
| NoM Unlock message and witness parsing | Core `nom_unlock::FixedUnlock` | None |
| NoM block hashes | Core `nom_send::AccountBlock::computed_hash` and the send and receive checks | Fill, sign and publish blocks |
| Durable log | Engine `log.rs`: hash-chained frames, exclusive lock, fsync, at most four frames | A session journal with more frames |
| Bob's long recovery | Engine `RecoveryJournal` (`recover`, `retain_long`, `prepare_handoff`) | Drive it from the runtime |
| Send-confirmed timing | Engine `funding.rs` and `exchange::resolution` | Use it in the state machine |
| Bitcoin two-leaf output | Core `taproot`. Engine `bitcoin::{funding_proof, claim_template, claim_witness, refund_witness, refund_context}` | Fund the output; build and sign claim and refund spends |
| NoM Type-2 entry checks | Engine `bitcoin::nom_point_lock`: Create against the Bitcoin adaptor point, Unlock and Reclaim | None |
| RPC access | `local_http.rs` starts a `curl` process per request, loopback only | An in-process HTTP client |
| Network selection | `bitcoin/observe.rs` and `refund_context.rs` hard-code `Network::Regtest` | Network from configuration |
| Peer messages | None | Messages and transports |
| Orchestration | Only one-off overlays: `devnet/*.go.txt`, `devnet/v1b_regtest_spends.rs.txt` | State machine, runtime, CLI |
| Local network | Engine `devnet/runner.py` (RC3, five roles). Upstream go-zenon `dev` (renamed to `dev-0.0.x` at the end of 2026, as everywhere below) has `test/devnet` (`build-image.sh`, `up.sh all-on`) and `test/e2e` | Demo harness |

## Profiles

The MVP implements the two profiles already exercised on the RC3 devnet and regtest. It does not change either profile.

**v1a, NoM to NoM:**
- Alice knows the scalar `t` and publishes `T = tG`.
- Alice funds the long leg to Bob with expiry `E_long`. Bob funds the short leg to Alice with expiry `E_short < E_long`.
- Both legs use `PointTypeBIP340` (1). Each entry's lock is the funder's lock key plus a hash of the whole agreement times `G` (`src/session/lock.rs`), so an entry fits one swap only.
- Each funder gives the recipient a pre-signature over that entry's fixed-recipient Unlock message, adapted with `T`.
- A direct Unlock pays its sender, so Alice sends the short Unlock and Bob sends the long Unlock.

**v1b, NoM to Bitcoin:**
- Alice funds a BIP341 output with the NUMS internal key and two leaves. The claim leaf needs Alice's and Bob's signatures. The refund leaf needs Alice's signature after locktime `L`.
- Bob funds a NoM `PointTypeSecp256k1Point` (2) entry locked to `T`, with Alice as fixed destination and expiry `E_short`.
- Alice gives Bob a pre-signature on the claim transaction, adapted with `T`.
- Alice's Unlock reveals `t` on NoM. Bob then completes Alice's signature and claims the bitcoin.

### v1a sequence

1. **Offer and accept.** Both parties journal the agreement:
   - chain identifier, genesis, accounts, tokens and amounts;
   - lock keys, `T`, `E_short`, `E_long` and margins.

   Its digest binds every later message.
2. **Alice funds the long leg.** She publishes the long Create and waits until the contract executes it. The entry identifier is the Create send hash.
3. **Alice to Bob:** the long entry identifier and the long pre-signature.
4. **Bob verifies and funds the short leg.**
   - He checks the long entry on chain: amount, token, lock key, destination and expiry.
   - He checks the pre-signature against the Unlock message he derives himself.
   - He checks the timing rules below.
   - He then publishes the short Create and waits until it is executed.
5. **Bob to Alice:** the short entry identifier and the short pre-signature.
6. **Alice unlocks the short leg.** She verifies both. If her unlock deadline has not passed, she completes the pre-signature with `t` and sends the short Unlock.
7. **Bob unlocks the long leg.** When he sees the short Unlock send, he extracts `t` and journals it through `RecoveryJournal`. He then completes the long pre-signature and sends the long Unlock.
8. **Payouts.** Each recipient publishes the receive block that credits its payout.

### v1b sequence

1. **Offer and accept** as above, adding Bitcoin keys, Bob's payout output key, the fee and `L`.
2. **Alice funds the Bitcoin output** and waits for the agreed number of confirmations.
3. **Alice to Bob:** the outpoint, the claim template and her adapted claim pre-signature.
4. **Bob verifies and funds NoM.**
   - He checks the output and the pre-signature against the claim signature hash.
   - He checks the timing rules below.
   - He then publishes the NoM Create and waits until it is executed.
5. **Bob to Alice:** the NoM entry identifier.
6. **Alice unlocks NoM.** She verifies the entry and, before her deadline, sends the Unlock that carries `t`.
7. **Bob claims the bitcoin.**
   - He reads `t` from the Unlock send and checks that `tG = T`.
   - He completes Alice's signature and adds his own.
   - He broadcasts the claim before Alice's refund becomes valid at `L`.
8. **Payout.** Alice publishes the NoM receive block for her payout.

### Timing rules

**Contract rules.** These hold on go-zenon `dev` at `e4d3b59` (`vm/embedded/implementation/ptlc.go`):
- A Create is refused when its momentum timestamp is at or after its expiry.
- An Unlock is refused at or after the expiry.
- A Reclaim is refused before the expiry.
- A delayed contract receive keeps the momentum that confirmed the send (`zenon/mock/ptlc_delayed_receive_test.go`). Deadlines therefore apply to when the send is confirmed.

**Margins.** The state machine enforces these rules with configured margins:
- `t_confirm` is the worst-case time for a send to reach the required confirmations. It includes a shallower reorganization that drops the send, and the new block after it.
  - go-zenon makes a momentum about every 10 seconds. A send then needs about `10 * (confirmations + 1)` seconds, and about twice that if it is dropped just before it is deep enough. Missed momentums and a proof-of-work search add to it.
  - That holds if the pillars are peers of the party's node. A node hands a block only to its own peers, which do not pass it on. With few pillars among them, the block waits until one of those makes a momentum.
  - Someone can fill the momentums with blocks that pay more. The party then pays more, twice as much if its account can, three momentums later, and again after three more. So each bid adds 30 to 40 seconds, and the search for its proof of work if fused plasma falls short. For an Unlock whose `t` is out, one full momentum is enough, 10 to 20 seconds. An Unlock pays with nearly all the fused plasma of its account from the start, so the more QSR is fused for the account, the fewer bids it needs (`docs/SAFETY.md`, Known limitations).
  - A node whose newest momentum is older than `confirm + skew` counts as behind, so a sum near 10 seconds would hold sends back most of the time. A `confirm` longer than five minutes counts as five minutes there, and a `skew` longer than a minute as one minute. A node whose last twelve momentums took more than 240 seconds, twice as long as they should, counts as behind too.
  - New terms need a `confirm` of at least 10 seconds for each of the `confirmations`. More is for the parties to judge: `accept --expect` does not limit it, and it comes with Alice's terms.
- `skew` bounds the clock difference between the local host and the chain timestamps.

**Bob funds only if** both conditions hold:
- `now + t_confirm + alice_window < E_short`, and
- `E_short + t_confirm + bob_window <= E_long` for v1a, or `E_short + btc_claim_window <= L` for v1b.

**Alice's deadline.** Alice sends the Unlock only before `E_short - t_confirm - skew`. After that she never sends it for the first time. A late Unlock is refused, but its data still reveals `t`, so Bob could take her leg and reclaim his own. Past the deadline she waits for `E_long` or `L` and reclaims or refunds. An Unlock that her node took before the deadline has revealed `t` already: if a reorganization drops it, she signs another one until `E_short`.

**Bob reacts immediately.** Bob acts on an Unlock send as soon as it appears, whatever its confirmation state, because knowing `t` never hurts him. He reclaims the short leg only after `E_short`. An Unlock that he saw with the required confirmations, from before then, holds his Reclaim back, but only until `E_short + skew + t_confirm`: an entry still there by then was not unlocked. One that he saw with fewer does not hold it back. If that Unlock stands after all, the contract executes it first and refuses his Reclaim.

**Locktime type.** v1b uses a Unix-time `L`, which BIP65 compares with the median time past, so both chains share one clock domain. On regtest with current timestamps, median time past trails wall time, which only lengthens Bob's claim window. On signet a miner can push it up to two hours ahead, which the agreement's checks allow for (`docs/TESTNET_PLAN.md`, item 1). The demo mines regtest blocks with current timestamps.

## Architecture

All new code goes into the existing crate, in these new modules:

```text
src/session/            agreement, roles, messages and state machines (pure, no I/O)
src/session/journal.rs  write-ahead session journal on the log.rs framing
src/nom/                JSON-RPC client; ABI encoding for Create, Unlock, Reclaim and plasma Fuse;
                        send and receive block construction and Ed25519 signing
src/btc/                bitcoind JSON-RPC client; funding address; claim and refund spends
src/peer/               signed message envelopes; directory mailbox and TCP transports
src/runtime.rs          loop: poll chains and peer, feed the state machine, execute actions
src/bin/ptlc-swap/      CLI: keygen, offer, accept, run, status
```

Design principles:

1. **Pure core.** The core is `step(state, event, now) -> (state, actions)`.
   - Events are peer messages, chain observations and timer ticks.
   - Actions publish a block or transaction, send a message, or wait.
   - Table-driven tests cover every transition without a network.
2. **Write-ahead actions.** The runtime journals each action with its exact signed bytes as pending before the bytes leave the process. After a restart it republishes the same bytes or settles the outcome by observation. It signs a different block for the same intent only in place of one that its node does not hold, or that waits in its pool and pays too little, and at most one of them can execute (`docs/SAFETY.md`, Replaced blocks). This keeps the engine's existing unknown-outcome discipline.
3. **MVP custody.** Secrets live in a per-session keystore file with mode 0600 inside the session directory: lock keys, `t`, the account key and the Bitcoin keys. Values are held in `Zeroizing` buffers, and extracted witnesses are held as `CompletionSecret`. Production custody is out of scope.
4. **Synchronous code.** The engine uses only the standard library and no async runtime. The HTTP client speaks HTTP/1.1 over a standard `TcpStream` for loopback endpoints. TLS can follow behind the same trait when remote nodes come into scope.
5. **Reuse.** Existing modules are used through their public functions. `RecoveryJournal` keeps its format and becomes Bob's recovery step inside a session.

## Peer protocol

`docs/PROTOCOL.md` has the exact forms.

| Message | Profile | Content |
| --- | --- | --- |
| `Offer`, `Accept` | both | complete agreement |
| `LongFunded` | v1a | entry identifier, pre-signature |
| `ShortFunded` | v1a | entry identifier, pre-signature |
| `BtcFunded` | v1b | funding transaction, output index, claim template, pre-signature |
| `NomFunded` | v1b | entry identifier |
| `Abort` | both | reason code |

**Envelope.** Each message carries the protocol version, session identifier, agreement digest and a sequence number, plus the sender's identity key and an Ed25519 signature over the canonical body.

**Handling.** Messages are idempotent, and the runtime journals each received message before the state machine acts on it.

**Transports.** A directory mailbox serves tests on a single host. Newline-delimited JSON over TCP serves the demo across containers. Discovery, order books and NAT traversal are out of scope.

## Chain access

### NoM

The engine uses these go-zenon `dev` methods:
- **Read:**
  - `ledger.getFrontierMomentum` and `ledger.getFrontierAccountBlock`;
  - `ledger.getMomentumsByHeight`, for the genesis momentum that names the network and for the momentum at a noted height;
  - `ledger.getAccountBlockByHash`, which includes confirmation detail but reads only momentum-confirmed blocks;
  - `ledger.getAccountBlocksByHeight`, which also reads blocks still in the node's pool;
  - `ledger.getUnreceivedBlocksByAddress` and `embedded.ptlc.getById`.
- **Write:** `ledger.publishRawTransaction`.
- **Plasma:** `embedded.plasma.getRequiredPoWForAccountBlock`.

A block pays with fused plasma when the account has enough; the demo fuses QSR for Bob during setup, and Alice's devnet account already has fused plasma. Otherwise the block pays with the account's available plasma plus proof of work at twice the node's quoted difficulty (decision 7). The engine refuses a block that would need more work than `pow::MAX_DIFFICULTY`. An Unlock pays with all the fused plasma of its account but what one more block takes. If that is less than twice the price, it adds proof of work up to that limit. Once `t` is out, it goes out as soon as it pays the price, and takes more work as it is found, without a limit. A send that three momentums pass over is replaced by one that pays more (`runtime::outbid`).

Block hashes are computed with core `nom_send`. A parity test also compares complete blocks with fixtures produced by the upstream e2e driver.

### Bitcoin

The engine calls `bitcoind` over JSON-RPC with cookie authentication:
- **Node:** `getnetworkinfo` for the release, and `getindexinfo` for the transaction index.
- **Chain:** `getblockchaininfo`, `getblockcount`, `getbestblockhash`, `getblockhash`, `getblockheader` and `getblock`.
- **Transactions:** `getrawtransaction`, `gettxout`, `gettxspendingprevout` and `getmempoolentry` for a bump child already in the mempool, and `getblockheader` for the blocks that are left before a refund.
- **Sending:** `sendrawtransaction`, and `submitpackage` for a spend with its child.
- **Fees:** `estimatesmartfee`, and `getmempoolinfo` for the feerate from which on the node takes a transaction.
- **Wallet:** Alice funds her output with `createrawtransaction`, `fundrawtransaction` and `signrawtransactionwithwallet`, and `lockunspent` locks its coins, and gives those of a failed one back. `gettransaction` says what took a funding's place. A party's bump child takes its change address from `getrawchangeaddress` and is signed by the wallet too; `getwalletinfo` says until when that is unlocked, and `loadwallet` loads it. PSBT funding from an external wallet comes later.

The Bitcoin network comes from configuration. The regtest-specific header checks stay behind that selection. Signet was added after the MVP: see item 1 of `docs/TESTNET_PLAN.md`.

## Milestones

Each milestone is one or two pull requests and ends with its acceptance tests passing in CI.

| Milestone | Delivers | Acceptance |
| --- | --- | --- |
| M0 NoM client | HTTP client replacing the `curl` process; JSON-RPC; ABI encoding; send and receive blocks with signing | Byte parity with upstream e2e driver fixtures; a Create, Unlock, Reclaim and receive published on the upstream devnet |
| M1 Session core | Agreement, messages, both state machines for both profiles, session journal | Table-driven transition tests; every crash point replays to the same state; tests at each timing boundary |
| M2 v1a end to end | Runtime, directory mailbox, CLI | On the devnet: settlement; Alice reclaims when Bob never funds; both reclaim when Alice never unlocks; no Unlock after Alice's deadline |
| M3 v1b end to end | Bitcoin client, funding, claim and refund spends | On the devnet and regtest: settlement; refund when Bob never funds; both refund when Alice never unlocks |
| M4 Crash recovery | Kill harness | SIGKILL at each journaled step of the M2 and M3 runs; each restart ends in settlement or refund, never a loss |
| M5 Demo | Compose file for the upstream devnet and `bitcoind`; `make demo-v1a` and `make demo-v1b`; TCP transport; manual and nightly CI workflow | Both demos pass from a clean checkout |

M0 and the pure parts of M1 do not depend on each other and can proceed in parallel.

## Tests

- **Unit:** state machine tables, timing boundaries, envelope verification and block encoding.
- **Model:** an in-memory NoM and Bitcoin chain that applies the contract rules above, for fast scenario and crash-point tests.
- **Devnet:** upstream `test/devnet` at a pinned go-zenon commit, started with `up.sh fast` (see `docs/LIVE_TESTS.md`), with Bitcoin Core regtest. It runs nightly, on demand, and with the demos on pull requests that change the engine. The suite logs and node logs are uploaded as workflow artifacts; the session journals stay on the runner.

## Devnet assumptions

Before relying on the deadlines, the plan listed four assumptions to verify. All four hold on go-zenon `dev` at [`e4d3b59`](https://github.com/zenon-network/go-zenon/tree/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254), the revision the devnet workflow pins.

1. **Receive order. It holds, and consensus enforces it.**
   - A momentum that confirms a send to an embedded contract appends that send to the contract's FIFO queue ([`ledger_store.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/chain/momentum/ledger_store.go#L102-L111)).
   - The account-block verifier refuses a contract receive whose send is not at the front of that queue ([`account_block.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/verifier/account_block.go#L534-L581)).
   - A Reclaim confirmed after an Unlock therefore cannot be received first, and Alice's margin need not cover receive latency.
2. **Confirming-momentum rule. It holds, and consensus enforces it.**
   - A contract receive acknowledges the momentum that confirmed its send ([`supervisor.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/vm/supervisor.go#L538-L581)). The verifier refuses any other momentum ([`account_block.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/verifier/account_block.go#L416-L451)).
   - The PTLC contract takes its time from that momentum. Unlock needs it to be before the expiry ([`ptlc.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/vm/embedded/implementation/ptlc.go#L457-L463)); Reclaim needs it at or after the expiry ([`ptlc.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/vm/embedded/implementation/ptlc.go#L411-L417)).
   - The one exception is a Burn send from an embedded contract under the embedded refund spork. It does not cover user PTLC sends ([`embedded_refund.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/verifier/embedded_refund.go#L55-L65)).
3. **Entry visibility. It holds, with one refinement.**
   - Only a successful Create receive stores an entry ([`ptlc.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/vm/embedded/implementation/ptlc.go#L331-L345)). A failed receive resets the contract storage ([`vm.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/vm/vm.go#L483-L490)).
   - The refinement: `embedded.ptlc.getById` reads the account-pool frontier ([`ptlc.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/rpc/api/embedded/ptlc.go#L43-L61)), so an entry can appear before a momentum includes its receive.
   - By rules 1 and 2, the receive's outcome is already fixed once its send is confirmed.
4. **Regtest clock. It holds for the demo margins.**
   - Measured on Bitcoin Core 32.1 regtest with the demo's mining pattern. Right after the 101-block setup, median time past was 2 s ahead of wall time. With one block every 2 s, it fell 10 to 12 s behind within 15 s and stayed there.
   - A lagging median time past only delays Alice's refund, which gives Bob more time to claim. The 2 s lead stays within `skew` (10 s).

**Continuous check.** Each live v1a scenario in `tests/devnet_swap.rs` checks rules 1 and 2 for every PTLC contract receive it caused. The workflow pins its go-zenon commit, so the nightly run checks that commit. A go-zenon change that breaks either rule fails the first run after the pin moves to it.

## Decisions

| # | Decision | Choice |
| --- | --- | --- |
| 1 | Devnet target | Upstream go-zenon `dev` `test/devnet`, which is maintained upstream and enforces the PTLC spork in `all-on`, rather than the engine's RC3 runner |
| 2 | v1a lock type | Keep `PointTypeBIP340` with adaptor pre-signatures, which the core already implements and tests. `PointTypeSecp256k1Point` is simpler but publishes `t` on chain |
| 3 | Peer transport | Directory mailbox first; TCP in M5 |
| 4 | HTTP client | Standard-library loopback client; add TLS when remote nodes are in scope |
| 5 | v1b locktime | Unix time, one clock domain |
| 6 | Existing review and evidence code | Freeze it now. After M2, move `evidence/` and the review documents to a release archive and cut the README to a short developer guide |
| 7 | Proof-of-work plasma (added 2026-12-10, after M5) | Pay with proof of work when fused plasma falls short. The audit asked for it, and it lets an account act without fusing QSR. The search runs on every core before the block is journaled. The `Prepared` event carries the time the search took, so the session refuses a block that is ready only after its deadline |

## Out of scope

- Mainnet and real funds.
- Production key custody and wallets.
- Discovery, order books and routing.
- Sending ProxyUnlock through fee payers, and wildcard destinations. The engine still reads a counterparty's ProxyUnlock from any account, since it unlocks an entry just as an Unlock does (see `docs/SAFETY.md`).
- Reclaim-lock (`CreateWithReclaimLock`) profiles.
- MuSig2 keys on NoM.
- A graphical interface.
