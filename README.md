# PTLC Swap Engine

A two-party engine for point time-locked contract (PTLC) swaps on Zenon's Network of Momentum (NoM). It supports two profiles:
- **v1a** swaps NoM for NoM;
- **v1b** swaps NoM for Bitcoin.

It builds on [`ptlc-crypto-core`](https://github.com/edgepillar/ptlc-crypto-core) `v0.1.0` for adaptor signatures and NoM block checks.

> **Local development networks and synthetic keys only.** The engine refuses mainnet on both chains. It accepts Bitcoin signet as well as regtest, but it has run only on private chains, never on a public network. It keeps keys in local files (sealed with a passphrase only on request) and has had no independent review. Application and core use remain **NO-GO**.

## Status

The engine follows the MVP plan in `docs/MVP_PLAN.md`:

| Milestone | Delivered |
| --- | --- |
| M0 | Standard-library HTTP client, NoM ABI encoding, block signing and JSON-RPC client |
| M1 | Agreements, peer messages, the v1a state machines and a write-ahead session journal |
| M2 | Runtime, keystore, directory mailbox and the `ptlc-swap` command |
| M3 | v1b state machines and a Bitcoin Core client |
| M4 | A kill harness that aborts either party at every journal write of a settlement, and after its prepared refund |
| M5 | TCP transport and `make demo-v1a` / `make demo-v1b` |

Every milestone is accepted against an upstream go-zenon devnet. v1b is also accepted against Bitcoin Core regtest, and its demo runs on a private signet too.

After M5:
- a block pays with proof of work when its account's fused plasma falls short;
- v1b takes its Bitcoin network, regtest or signet, from the agreement;
- each live v1a scenario checks the PTLC contract's receive order and confirming-momentum rule, which the deadlines rely on.

After the Phase 2 review, the engine treats the counterparty as an adversary. Bob:
- finds an Unlock in any form any account sends, including a ProxyUnlock;
- funds only within limits he wrote beforehand.

Both parties:
- bump their own slow claim or refund with a child;
- count a Bitcoin spend, or a NoM entry's removal, only at the agreement's depth;
- hold every send that commits funds or reveals `t` once they see a deeper reorganization, also across restarts;
- can recheck, with `ptlc-swap recheck`, that what they relied on is still on both chains after the session ends.

Beyond that:
- v1b has a random-schedule model that includes reorganizations;
- a keystore can be sealed with a passphrase (Argon2id, XChaCha20-Poly1305);
- the TCP transport can accept only the peer's address;
- a build with the `tls` feature reaches remote nodes over TLS 1.3, trusting one pinned certificate;
- the CI demos run v1a over TCP and v1b over the mailbox.

Later reviews, of the command, the payouts, the node reads, the checks of peer input, block building and the CI, led to these changes. Both parties:
- send before they receive, so payouts from others cannot hold back a send, and receive their own proceeds before `run` ends;
- sign a new block at once when a reorganization has dropped one, and never while the node still holds it in a momentum. One in its pool is replaced only by a block that pays more;
- keep running a round's other actions while a NoM block cannot be paid for yet, search for proof of work at most 30 s a round, and time each prepared block from the start of its round;
- bring back a Create the node dropped once its entry's expiry has passed, so that the contract refunds it and the session ends;
- commit no funds and reveal no `t` while their NoM node's newest momentum is too old for a node that follows the chain.

When a reorganization drops a NoM send, publishing the same block again does not help: a go-zenon node offers a block to a connected peer once. The party signs a new block for the same call instead, and at most one of the two can execute. Alice does so for her Unlock until the entry's expiry, past her unlock deadline too, once Bob may have read `t` in it. Bob holds back his Reclaim only for an Unlock with the agreed confirmations, and not for good. The models of both profiles now also drop NoM sends in reorganizations, and a live test has the devnet drop such an Unlock.

Someone who fills the momentums decides what a block has to pay, and gets their fused plasma back. The engine used to pay twice the node's quote and then wait. Bob could so hold back Alice's Unlock, which has shown him `t`, until his entry expired, and end up with both legs. An Unlock now pays with nearly all the fused plasma of its account from the start, and with proof of work if that is less than twice the price. Once `t` is out, it goes out as soon as it pays the price, and pays more as its search for proof of work goes on. Any send that three full momentums pass over is replaced by one that pays more: twice as much if the account can, with proof of work where fused plasma falls short. For such an Unlock, one full momentum is enough. That makes the attack cost more and does not rule it out: `docs/SAFETY.md` says what a peer still needs to hold a send back. Two live tests fill the devnet's momentums.

Bob refuses a coinbase as Alice's funding, since its output matures only after 100 blocks. His claim and Alice's refund go out at the fee the agreement fixed, even above Bitcoin Core's default fee-rate ceiling, alone or in a package. A runtime needs Bitcoin Core 28.0 or later, whose `submitpackage` can lift that ceiling. A devnet run passes only if every test binary passed at least one test, and the workflow pulls its base images by pinned digest.

A check of the locked crates against published advisories moved serde_json to 1.0.157: before it, a node's answer nested through serde_json's private RawValue key could overflow the stack. The live tests no longer use a devnet pillar's producing address, whose node sends blocks from it on its own, and `devnet-fuse` waits for the momentum after genesis, since a new devnet's nodes drop a block that acknowledges genesis.

The kill harness now aborts each v1b party at every journal write of a settlement. It used to stop at the 14th, so Bob's 15th and last write was never interrupted. When a slow settlement outlives a deadline and writes one more `Tick`, the harness now aborts that party later, and it fails if a few more jobs still do not reach the end of a settlement. The models of both profiles crash each party at every write of a settlement, of a refund, and of a swap Bob never funds.

Mutation sweeps break the engine's guards one at a time: the conditions of both session machines, the checks on Bitcoin input, a NoM entry against the agreement and the Unlock that reveals `t`, the runtime's rules, Bob's limits, the peer envelope with its signature and the form of each message it carries, the session journal, the keystore, secret files and the mailbox, the HTTP and TCP transports, the JSON spellings of hex and amounts, the fee bump, what a NoM send pays, the NoM and Bitcoin node clients with the parsers of a node's answers, and how the command binds an Offer to the cards. The tests caught about two in three of them at first, and none of the misses was a bug in a published engine. With the tests added since, they catch all but fourteen. Of those, ten change nothing an input can reach and one does not compile. The other three need what a test cannot set up: more source addresses than a test host has, a race between two system calls, or a disk that reads back other bytes than it was given. `docs/MUTATION.md` has the counts and results, what is left and why, and how to run the sweeps again.

`docs/MVP_PLAN.md` records the outcomes of the plan's devnet assumptions. `docs/SAFETY.md` states what the engine guarantees, the assumptions behind those guarantees, where the code enforces them, and its known limitations. `docs/TESTNET_PLAN.md` lists what a public test network still needs, with the decisions that are still open.

## Layout

| Path | Role |
| --- | --- |
| `src/session` | Agreements of both profiles, peer messages, the pure state machines, and the session journal |
| `src/runtime` | The loop that drives a session, plus the keystore, mailbox and TCP transports, and devnet helpers |
| `src/nom` | NoM call data, block construction and signing, and the JSON-RPC client |
| `src/btc` | Bitcoin Core JSON-RPC client |
| `src/peer` | Signed message envelopes |
| `src/http` | Bounded HTTP/1.1 client, with TLS to a pinned certificate under the `tls` feature |
| `src/bin/ptlc-swap` | The command that runs one side of a swap |
| `src/bitcoin` | The two-leaf funding output, and the checks of its claim and refund spends |
| `fixtures/` | Byte-parity vectors and Bitcoin spend vectors used by the tests |

## Build and test

Cargo fetches `ptlc-crypto-core` from the Git revision pinned in `Cargo.toml`. No sibling checkout is needed.

```sh
cargo fetch --locked
cargo test --locked --offline
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
```

The tests named `tests/devnet_*.rs` are ignored by default. They run against a local devnet and, for v1b, regtest. Their module documentation lists the environment they need.

## Run a swap

```sh
GO_ZENON=$HOME/go-zenon make demo-v1a
GO_ZENON=$HOME/go-zenon make demo-v1b
```

The `Devnet acceptance` workflow runs these demos, the live tests and the kill harness nightly; `scripts/acceptance.sh` runs them locally. `docs/DEVNET_SWAP.md` explains the demo. It also covers each `ptlc-swap` command, the timing rules of both profiles, the transports, and restarting after a crash.

The `Dependency advisories` workflow checks the locked crates against the OSV advisory database every week and on each pull request that changes `Cargo.lock`; `scripts/advisories.sh` runs the same check locally. An advisory that does not reach the engine is listed, with the reason, in `scripts/advisories-allowed`.

## Phase 1 archive

Before the swap engine, this repository held offline recovery and review code for the fixed-recipient NoM profile. Two releases keep that work:
- [`evidence-archive-v1`](https://github.com/edgepillar/ptlc-swap-engine/releases/tag/evidence-archive-v1): the verification records in `evidence/`, the review manifests in `qualification/`, the review documents, and the full procedures of the recovery journal, the review commands and the RC3 devnet.
- [`phase1-archive-v1`](https://github.com/edgepillar/ptlc-swap-engine/releases/tag/phase1-archive-v1): the Phase 1 code itself, including:
  - the recovery journal and the exchange, scan, view, funding and payout modules;
  - the `ptlc-recover`, `ptlc-observe` and `ptlc-review` commands;
  - the RC3 runner and go-zenon test overlays in `devnet/`;
  - their fixtures and tests.

To read or reproduce those results, check out the matching tag.

## License

Licensed under either MIT or Apache-2.0 at your option. See `THIRD_PARTY_NOTICES.md` for reused material.
