# Bitcoin and NoM offline recovery review

This packet is the review entry point for the selected cross-chain proof,
comparison, journal and replay receipt. The [fixed-recipient NoM packet](NOM_RECOVERY_REVIEW.md)
retains its earlier scope. Independent assessment remains open. Application
and core remain **NO-GO**.

## Frozen subject

| Component | Selected revision |
| --- | --- |
| Swap engine | `9c819b1a03affcfa3fe7776058177b4323bda344` |
| Verification core | `cc64ecf2efd0d92d82f921b52ffad8390be28052` |
| Engine evidence | `14e409efd5203e2c5bf7318edb6945df1584c4e5` |

The [subject manifest](qualification/cross-chain-review-v1.json) pins both
source trees, ten linked native receipts, the portable lock and manifests,
the selected tool digests, 20 vendor archives and 120 registry inputs.
It also records the exact test membership of all 18 native harnesses. Use
the selected native dependency fingerprint of 81 packages and 153 edges.
The [older seed](evidence/portable-cargo-resolution.json) describes the
earlier workspace before the Bitcoin dependency was added.

The [latest native result](evidence/bitcoin-history-replay-receipt-native.json)
records 232 engine and 21 core cases on `aarch64-apple-darwin`. The earlier
chain includes the [initial failed refund run](evidence/bitcoin-nom-refund-pair-native.json)
and its completed rerun. Keep that history and the original streams with
their own source bindings.

A [fresh local reproduction](evidence/cross-chain-frozen-reproduction-native.json)
matched the lock, graph and all 18 harness memberships on the same host.
Its test command completed successfully. The storage task retained the
original output and held the scratch metadata after refusing its promotion.

## Inspect and reproduce

Run the checker from this packet with Git repositories containing the
selected objects. It reads the pinned revisions regardless of the checked-out
branches. The first invocation verifies the source and report chain. The
second also checks supplied dependency archive and registry bytes and both
original native streams. Keep raw streams in private evidence custody.

```sh
python3 qualification/verify_cross_chain_review.py --engine ENGINE_REPO --core CORE_REPO
python3 qualification/verify_cross_chain_review.py --engine ENGINE_REPO --core CORE_REPO \
  --dependency-inputs PRIVATE_INPUTS --stdout NATIVE_STDOUT --stderr NATIVE_STDERR
```

In `PRIVATE_INPUTS/registry`, use the manifest's relative registry paths.
In `PRIVATE_INPUTS/vendor`, use each archive name followed by its
`.crate` or `.zip` suffix. The stronger check validates archive bytes
and original stream digests. It counts named passes and successful harness
summaries in the original stdout. A toolchain or archived dependency's
trusted origin requires separate review.

For an independent build, use a fresh private target, seed the audited Cargo
cache, and unpack the pinned vendor archives with safe path checks. The
[layout and tree hash procedure](NOM_RECOVERY_REVIEW.md#native-reproduction)
applies with this packet's workspace manifests, lock and registry inputs.
Use `qualification/cargo_graph.py` on locked offline metadata for the
selected target. The graph must match this packet's fingerprint. Select the
recorded Cargo, compiler and runtime transport and retain their digests.
Keep actual exits and complete stdout and stderr, including failures.

```sh
cargo metadata --offline --locked --filter-platform aarch64-apple-darwin --format-version 1 > CARGO_METADATA.json
cargo test --offline --locked --release --tests --workspace \
  --features ptlc-crypto-core/nom-original,ptlc-crypto-core/musig2 --jobs 2 -- --test-threads=4 \
  > CARGO_STDOUT.log 2> CARGO_STDERR.log
cargo_exit=$?
```

Pass the retained files and the actual exit to the checker. It compares the
lock, path-independent dependency graph and test membership per harness.
Case order and elapsed time may vary. Keep the executed source, target,
toolchain, command and complete streams with the independent result.

```sh
python3 REVIEW_CHECKER --engine ENGINE_REPO --core CORE_REPO \
  --reproduction-metadata CARGO_METADATA.json --reproduction-lockfile Cargo.lock \
  --reproduction-stdout CARGO_STDOUT.log --reproduction-exit "$cargo_exit"
```

## Review questions

| Boundary | Code and native evidence | Independent check |
| --- | --- | --- |
| Bitcoin claim and refund | [Proof evaluation](src/bin/ptlc-review/bitcoin_funding.rs), [archive verification](evidence/bitcoin-funding-spend-archive-native.json) | Check exact outpoint, template, full adaptor point, witness IDs and inclusion lock clock. Distinguish a valid claim witness with a different adaptor nonce from a completion linked to the selected swap. |
| Fixed-recipient NoM execution | [Type-2 confirmation](src/bitcoin/nom_point_lock.rs), [Unlock payout](evidence/bitcoin-nom-type-two-payout-native.json), [Reclaim](evidence/bitcoin-nom-type-two-reclaim-native.json) | Check the creator, entry, destination, account signature and receive ordering. Treat a contract payout send, a method error and the recipient's signed receive as separate outcomes. |
| Mixed outcomes and selected forks | [Outcome comparison](src/bin/ptlc-review/bitcoin_outcome/comparison.rs), [comparison evidence](evidence/bitcoin-nom-outcome-comparison-native.json) | Reproduce both mixed directions and the depth change after reinclusion. Assess whether equal policy and NoM source selection support each reported comparison. |
| Evidence after placement loss | [Witness replay](src/bin/ptlc-review/bitcoin_witness_history.rs), [witness evidence](evidence/bitcoin-nom-witness-history-native.json) | Reproduce the preserved first capture after placement loss and after later omission. Separate knowledge from retained inputs, public dissemination, and chain inclusion. |
| Crash and restoration | [History storage](src/bitcoin/evidence_history.rs), [process-death evidence](evidence/bitcoin-evidence-history-process-death-native.json), [replay receipt](evidence/bitcoin-history-replay-receipt-native.json) | Review serialization, durability boundaries, the externally held checkpoint and the exact replay receipt on a recovered copy. Hardware power loss and cross-host storage behavior require separate qualification. |

Source and archived inputs support offline checks. The positive mixed outcome
matrix uses modeled checked NoM placements. The retained corpus lacks an
account-signed Type-2 Unlock and Reclaim pair for an end-to-end positive CLI
case. Hosted CI, Bitcoin Core regtest, NoM devnet, canonicality, finality, and
independent assessment remain open for this exact subject. Record findings
against the pinned source and identify the exercised fixture or original
evidence before updating any acceptance status.
