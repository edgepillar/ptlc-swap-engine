# PTLC Swap Engine

Two parties who do not trust each other swap tokens on Zenon's Network of Momentum (NoM), or NoM tokens for bitcoin, without a third party. Each runs this engine with its own keys and its own nodes. It uses point time-locked contracts (PTLCs) and adaptor signatures from [`ptlc-crypto-core`](https://github.com/edgepillar/ptlc-crypto-core) `v0.1.0`.

| Profile | Swaps |
| --- | --- |
| **v1a** | NoM tokens for NoM tokens |
| **v1b** | NoM tokens for bitcoin |

> **Local development networks and synthetic keys only.** The engine refuses mainnet on both chains. It accepts Bitcoin signet as well as regtest. Three swaps have run on public signet, whose coins have no value; everything else ran on private chains. It keeps keys in local files (sealed with a passphrase only on request) and has had no independent review. Application and core use remain **NO-GO**.

## How a swap works

Both parties lock their funds for each other. The two locks open with the same secret, `t`, which only Alice knows at first.

1. **Agree.** Alice offers the terms. Bob accepts them only within limits that he wrote down before.
2. **Alice locks** her tokens or bitcoin for Bob, and Bob checks the lock.
3. **Bob locks** his tokens for Alice, and Alice checks that lock.
4. **Alice takes** Bob's tokens. Her transaction shows `t` to Bob.
5. **Bob takes** what Alice locked, with `t`.

Both locks also expire, Bob's first. If one party stops on the way, the other takes its own funds back after the expiry. A party that is online when it has to be pays only if it is paid. `docs/SAFETY.md` says exactly what the engine guarantees, what that assumes and where it ends.

## Try it

One command runs a whole swap between two parties on a fresh devnet in Docker:

```sh
git clone --branch dev-0.0.x https://github.com/zenon-network/go-zenon $HOME/go-zenon
GO_ZENON=$HOME/go-zenon make demo-v1a
GO_ZENON=$HOME/go-zenon make demo-v1b
```

The first swaps NoM for NoM, and the second NoM for bitcoin, on regtest.

A demo takes about three minutes, and longer the first time, when it builds the devnet too. You need Rust 1.90 or later, Go, Docker with its `compose` plugin, `python3`, `curl` and, for v1b, Bitcoin Core 28.0 or later. The go-zenon checkout has to be on the branch `dev-0.0.x`, the original node, which has the devnet. It was called `dev` until the end of 2026. `main` and `dev` hold another node now, `go-zenon-v1`. The engine runs on both: `docs/LIVE_TESTS.md` says how to put the new one into the devnet.

`docs/DEVNET_SWAP.md` takes you through the same swap step by step, also with the two parties on different hosts. It says what to do when something goes wrong, too.

## What the engine does for a party

- **It trusts no counterparty.** It checks every entry, transaction and signature against the agreement before it acts on it.
- **It survives crashes.** It journals each decision before it acts on it, so `ptlc-swap run` goes on where it was stopped. `ptlc-swap status` says at any time what comes next, and until when.
- **It follows reorganizations.** Nothing counts before it has the agreed depth. When a reorganization drops a send, the party brings it back.
- **It gets its sends confirmed.** It pays with fused plasma or proof of work, pays more when momentums are full, can give its blocks to several nodes, and can bump a slow Bitcoin claim or refund.
- **It commits no funds while something is wrong,** such as a node that is behind, plasma that is too expensive, or a reorganization deeper than agreed. Alice also sees first that her blocks get into the chain, before she locks bitcoin and before she shows `t`.
- **It runs where the parties are.** They exchange signed messages through a shared directory or over TCP, for which one of them needs an address. A build with the `tls` feature reaches remote nodes over TLS 1.3, and trusts one pinned certificate.

## How it is tested

- **Models of both chains** run whole swaps with random delays, crashes and reorganizations. No run may leave a party paying without being paid. Each pull request runs 20,000 swaps of each of three models.
- **A simulated world** runs whole swaps of both profiles between two real engines, on a model of the NoM network with its nodes, pillars and contract, and one of a Bitcoin network with a miner and a fee market. Processes are killed, nodes fail or hang, branches lose as deep as the agreement allows and calls get lost, often several at once and when it matters most. Each pull request runs 14,000 swaps there, some of them on nodes of go-zenon's new kind, and 6,000 more in which one party runs no engine and does what it likes: it funds and says what was not agreed, waits until the last second, spends its coins twice and babbles. It may write the terms as far as its peer's limits let it, and have a pillar or some of the miners on its side.
- **Live tests** run swaps on a devnet of each of go-zenon's two nodes and on Bitcoin Core regtest every night, with nodes that fail, a devnet that splits, and momentums and pools that are full.
- **A kill harness** kills each party at every journal write of a swap and restarts it.
- **Mutation sweeps** put 1,300 single faults into the engine's checks. The tests catch all but 13, and `docs/MUTATION.md` says why those are left. CI puts them all in again in each week that changed something.

None of this replaces an independent review.

## Documents

| Document | What it says |
| --- | --- |
| `docs/DEVNET_SWAP.md` | How to do a swap, step by step: what to choose, and what to do when something goes wrong |
| `docs/COMMAND_REFERENCE.md` | What the command does in detail: its files, the timing rules, restarts, bumps and remote nodes |
| `docs/LIVE_TESTS.md` | The demo, the acceptance suites, the live tests and the kill harness |
| `docs/PROTOCOL.md` | What the two parties send each other and publish, byte for byte, for a second implementation or a review without the code |
| `docs/SAFETY.md` | What the engine guarantees, what that assumes, and the known limitations |
| `docs/REVIEW_GUIDE.md` | Where to look first in a review, and what to ask |
| `docs/TESTNET_PLAN.md` | What a public test network still needs, with the open decisions |
| `docs/SIGNET_RUNBOOK.md` | How to do a swap on public signet, and what the first three showed |
| `docs/MVP_PLAN.md` | The design: both protocols, the timing rules and the decisions behind them |
| `docs/MUTATION.md` | The mutation sweeps and what they found |
| `docs/HISTORY.md` | The milestones, and what changed after them |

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
| `fixtures/` | Examples of the protocol, byte-parity vectors, Bitcoin spend vectors, and journals of older engines |

## Build and test

Cargo fetches `ptlc-crypto-core` from the Git revision pinned in `Cargo.toml`. No sibling checkout is needed.

```sh
cargo fetch --locked
cargo test --locked --offline
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
```

`python3 -I scripts/check_protocol.py` checks the examples of `docs/PROTOCOL.md` without the engine.

The tests named `tests/devnet_*.rs` are ignored by default. They run against a local devnet and, for v1b, regtest. Their module documentation lists the environment they need.

The `Devnet acceptance` workflow runs the demos, the live tests and the kill harness every night, and the demos on pull requests; `scripts/acceptance.sh` runs them locally. The `Dependency advisories` workflow checks the locked crates against the OSV advisory database every week and on each pull request that changes `Cargo.lock`; `scripts/advisories.sh` runs the same check locally. An advisory that does not reach the engine is listed, with the reason, in `scripts/advisories-allowed`.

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
