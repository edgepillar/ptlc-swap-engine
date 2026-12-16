# PTLC Swap Engine

A two-party engine for point time-locked contract (PTLC) swaps on Zenon's Network of Momentum (NoM). It supports two profiles:
- **v1a** swaps NoM for NoM;
- **v1b** swaps NoM for Bitcoin.

It builds on [`ptlc-crypto-core`](https://github.com/edgepillar/ptlc-crypto-core) `v0.1.0` for adaptor signatures and NoM block checks.

> **Local development networks and synthetic keys only.** The engine refuses mainnet, keeps keys in plain files and has had no independent review. Application and core use remain **NO-GO**.

## Status

The engine follows the MVP plan in `docs/MVP_PLAN.md`:

| Milestone | Delivered |
| --- | --- |
| M0 | Standard-library HTTP client, NoM ABI encoding, block signing and JSON-RPC client |
| M1 | Agreements, peer messages, the v1a state machines and a write-ahead session journal |
| M2 | Runtime, keystore, directory mailbox and the `ptlc-swap` command |
| M3 | v1b state machines and a Bitcoin Core client |
| M4 | A kill harness that aborts either party at every journal write |
| M5 | TCP transport and `make demo-v1a` / `make demo-v1b` |

Every milestone is accepted against an upstream go-zenon devnet. v1b is also accepted against Bitcoin Core regtest.

After M5:
- a block pays with proof of work when its account's fused plasma falls short;
- v1b takes its Bitcoin network from the agreement;
- each live v1a scenario checks the PTLC contract's receive order and confirming-momentum rule, which the deadlines rely on.

`docs/MVP_PLAN.md` records the outcomes of the plan's devnet assumptions. `docs/SAFETY.md` states what the engine guarantees, the assumptions behind those guarantees, where the code enforces them, and its known limitations.

## Layout

| Path | Role |
| --- | --- |
| `src/session` | Agreements of both profiles, peer messages, the pure state machines, and the session journal |
| `src/runtime` | The loop that drives a session, plus the keystore, mailbox and TCP transports, and devnet helpers |
| `src/nom` | NoM call data, block construction and signing, and the JSON-RPC client |
| `src/btc` | Bitcoin Core JSON-RPC client |
| `src/peer` | Signed message envelopes |
| `src/http` | Bounded HTTP/1.1 client |
| `src/bin/ptlc-swap` | The command that runs one side of a swap |
| `src/bitcoin`, recovery journal, scan, view and exchange modules; `ptlc-recover`, `ptlc-observe`, `ptlc-review` | Phase 1 recovery and review code, frozen |
| `devnet/` | go-zenon test overlays used by CI, and the frozen RC3 runner |
| `fixtures/` | Byte-parity and review fixtures used by the tests |

## Build and test

Cargo fetches `ptlc-crypto-core` from the Git revision pinned in `Cargo.toml`. No sibling checkout is needed.

```sh
cargo fetch --locked
cargo test --locked --offline
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
python3 -B -m unittest discover -s devnet
```

Some Phase 1 HTTP tests run `curl` against a loopback listener. Set `PTLC_TEST_CURL` to choose the executable.

The tests named `tests/devnet_*.rs` are ignored by default. They run against a local devnet and, for v1b, regtest. Their module documentation lists the environment they need.

## Run a swap

```sh
GO_ZENON=$HOME/go-zenon make demo-v1a
GO_ZENON=$HOME/go-zenon make demo-v1b
```

The `Devnet acceptance` workflow runs these demos, the live tests and the kill harness nightly; `scripts/acceptance.sh` runs them locally. `docs/DEVNET_SWAP.md` explains the demo. It also covers each `ptlc-swap` command, the timing rules of both profiles, the transports, and restarting after a crash.

## Phase 1 archive

Release [`evidence-archive-v1`](https://github.com/edgepillar/ptlc-swap-engine/releases/tag/evidence-archive-v1) holds the Phase 1 material:
- the verification records in `evidence/`;
- the review manifests in `qualification/`;
- the review documents;
- the full procedures of the recovery journal, the review commands and the RC3 devnet.

The recovery and review code remains here unchanged. To read or reproduce those results, check out that tag.

## License

Licensed under either MIT or Apache-2.0 at your option. See `THIRD_PARTY_NOTICES.md` for reused material.
