# PTLC Swap Engine

A two-party engine for point time-locked contract (PTLC) swaps on Zenon's Network of Momentum (NoM). It supports two profiles:
- **v1a** swaps NoM for NoM;
- **v1b** swaps NoM for Bitcoin.

It builds on [`ptlc-crypto-core`](https://github.com/edgepillar/ptlc-crypto-core) `v0.1.0` for adaptor signatures and NoM block checks.

> **Local development networks and synthetic keys only.** The engine refuses mainnet, keeps keys in local files (sealed with a passphrase only on request) and has had no independent review. Application and core use remain **NO-GO**.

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

Every milestone is accepted against an upstream go-zenon devnet. v1b is also accepted against Bitcoin Core regtest.

After M5:
- a block pays with proof of work when its account's fused plasma falls short;
- v1b takes its Bitcoin network from the agreement;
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
- never replace a block the node still holds, in a momentum or in its pool;
- keep running a round's other actions while a NoM block cannot be paid for yet, search for proof of work at most 30 s a round, and time each prepared block from the start of its round;
- publish a Create the node dropped again once its entry's expiry has passed, so that the contract refunds it and the session ends.

Bob refuses a coinbase as Alice's funding, since its output matures only after 100 blocks. His claim and Alice's refund go out at the fee the agreement fixed, even above Bitcoin Core's default fee-rate ceiling, alone or in a package. A runtime needs Bitcoin Core 28.0 or later, whose `submitpackage` can lift that ceiling. A devnet run passes only if every test binary passed at least one test, and the workflow pulls its base images by pinned digest.

A check of the locked crates against published advisories moved serde_json to 1.0.157: before it, a node's answer nested through serde_json's private RawValue key could overflow the stack. The live tests no longer use a devnet pillar's producing address, whose node sends blocks from it on its own, and `devnet-fuse` waits for the momentum after genesis, since a new devnet's nodes drop a block that acknowledges genesis.

The kill harness now aborts each v1b party at every journal write of a settlement. It used to stop at the 14th, so Bob's 15th and last write was never interrupted. When a slow settlement outlives a deadline and writes one more `Tick`, the harness now aborts that party later, and it fails if a few more jobs still do not reach the end of a settlement. The models of both profiles crash each party at every write of a settlement, of a refund, and of a swap Bob never funds.

A mutation sweep broke the session machines' guards one at a time: 28 mutants of the funding, unlock and refund conditions and of the agreement's rules. The tests caught 19. Most of the nine they missed were in v1b, whose deadlines were checked only against the functions that compute them. Dropping `confirm` from Alice's unlock deadline would have let her last Unlock confirm after `E`, where the contract refuses it although it still reveals `t`. The v1b deadlines are now pinned with the reason for each, every v1b timing rule is tested at its boundary, and both profiles test an Unlock confirmed exactly at the expiry. Tests now also cover the limit of 100 Bitcoin confirmations and the depth at which Alice announces her funding. The new tests catch all nine.

A second sweep broke the checks on Bitcoin input: Alice's funding transaction and proof, the claim template Bob verifies her pre-signature over, and the reviews of the engine's own claim and refund. The tests caught 21 of 29 mutants. New tests catch five of the misses: a funding transaction with no inputs, a proof that matches the transaction twice, a fee of the whole output, a refund of another version, and a signature with a sighash byte. The other two drop the check that the bytes re-encode exactly; the Bitcoin decoder already refuses every non-canonical form the tests try, so no input reaches that check.

A third sweep broke 22 guards in the runtime and the v1b funding lookup. The tests caught 16. New tests catch five of the misses:
- a NoM node on chain 1 accepted;
- a Bitcoin node's genesis left unchecked;
- a Bitcoin node's release left unchecked;
- a funding output chosen by its script alone;
- a party's own send counted as confirmed one momentum early.

The last miss lets `keys_match` accept a Bob keystore with an adaptor, but no such keystore can be read: a key file for Bob with an adaptor secret is refused.

A fourth sweep broke the checks of a NoM entry against the agreement and of the Unlock that reveals `t`. The tests caught 12 of 23 mutants. No test changed v1b's NoM entry, so dropping any of its eight fields went unseen, although Alice's Unlock of that entry reveals `t`. In v1a, no test changed an entry's id, and none showed a funder its own entry changed. New tests catch all ten. The last miss drops v1a's filter on the Unlock's entry id; ptlc-crypto-core already refuses a call for another entry.

A last, smaller sweep tried Bob's limits and the peer envelope. Two of the nine mutants that compiled got past the tests: an Offer whose NoM leg is in another token met a v1b `pay` limit, and an oversized envelope went unrefused when written. Both are tested now, with the largest `BtcFunded` a peer accepts shown to fit.

A sixth sweep tried how secrets and messages are read from files. The tests caught 9 of 16 mutants. New tests catch five of the misses:
- the file-type check on a secret file: the test FIFO had been refused for its permissions;
- the refusal of a key document with an escape;
- the Bitcoin cookie's privacy and prefix checks;
- a mailbox link to a genuine message elsewhere.

The other two cannot be reached. The keystore's role check sits behind decryption that already binds the role. The mailbox's file-type check only repeats what reading a FIFO or a directory gives.

A seventh sweep tried the HTTP client's reading of responses and its URL and header rules. The tests caught 17 of 26 mutants. Two cases of the framing test lacked a body, so they failed before the rule they named was reached. Each now carries a body that would otherwise parse. New cases also cover:
- a head that never ends;
- a spaced header name;
- a transfer coding other than `chunked`, or `chunked` twice;
- chunk sizes with a sign or nine digits;
- a long chunk extension;
- a chunk without its CRLF.

The tests now catch all nine.

An eighth sweep tried the TCP transport's limits. The tests caught 7 of 13 mutants. New tests catch five of the misses:
- the envelopes one connection gives;
- the bytes one connection gives;
- the cap on envelopes in one `receive`, with a connection beyond it left in the backlog;
- trimming a connection to the room left;
- an IPv4 peer of a dual-stack listener matching its allow-list entry.

The last miss drops the time budget of one `receive`. Testing it needs connections from more source addresses than a test host has.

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
