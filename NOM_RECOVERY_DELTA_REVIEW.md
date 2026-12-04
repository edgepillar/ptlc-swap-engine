# Fixed-recipient NoM recovery delta

This packet selects the observation, capture comparison and local recovery
changes after the preceding Bitcoin archive proof. The earlier
[NoM packet](NOM_RECOVERY_REVIEW.md) provides protocol and journal context.

| Component | Selected revision |
| --- | --- |
| Swap engine | `5082bd630a3014f4e706ca0bdb656c3899c5a633` |
| Verification core | `cc64ecf2efd0d92d82f921b52ffad8390be28052` |
| Native evidence | `4766351895c4c6449f4d3ebb22301cf7831b22ae` |

The [subject manifest](qualification/nom-recovery-delta-v1.json) pins the
preceding receipt and 16 subsequent NoM receipts. It binds each receipt
to its own evidence commit and executed source tree. The terminal native
result covers 241 engine and 21 core cases on `aarch64-apple-darwin`.
The locked workspace uses the same 81-package, 153-edge dependency graph as
the pinned [dependency inventory](qualification/cross-chain-review-v1.json).

A fresh local build reconstructed the workspace from the selected Git
objects on the same host. It matched the locked graph, workspace lockfile
and the exact membership of all 262 tests across 18 harnesses. The
[reproduction receipt](evidence/nom-recovery-delta-frozen-reproduction-native.json)
pins the new Cargo metadata, test streams and checker result separately
from the original native run.

The separate [native upstream comparison](NOM_UPSTREAM_OBSERVATION.md)
covers the selected go-zenon release candidate and development revision.

## Inspect and reproduce

Provide local Git repositories containing the selected revisions. The
checker verifies the source and report chain from the named Git objects
regardless of their checked-out branches. With both original terminal
streams, it verifies their hashes, Cargo exit marker and exact test
membership. Keep raw streams and dependency bytes in private custody.

```sh
python3 -B qualification/verify_cross_chain_review.py --subject nom-recovery-delta \
  --engine ENGINE_REPO --core CORE_REPO

python3 -B qualification/verify_cross_chain_review.py --subject nom-recovery-delta \
  --engine ENGINE_REPO --core CORE_REPO --dependency-inputs PRIVATE_INPUTS \
  --stdout NATIVE_STDOUT --stderr NATIVE_STDERR
```

Use the [workspace layout and locked commands](CROSS_CHAIN_RECOVERY_REVIEW.md#inspect-and-reproduce)
with this packet's engine, core and evidence revisions. The checker accepts
the same `--reproduction-metadata`, `--reproduction-lockfile`,
`--reproduction-stdout` and `--reproduction-exit` inputs with
`--subject nom-recovery-delta`. An independent record should identify
the selected source, platform, toolchain, verified archive inputs, actual
test exit and files reviewed.

## Independent review questions

| Boundary | Selected evidence | Question |
| --- | --- | --- |
| Interrupted collection | [Reference ordering](evidence/nom-collection-attempt-reference-order-native.json), [HTTP interruption](evidence/nom-collection-http-interruption-native.json), [account read progress](evidence/nom-attempt-account-progress-native.json) | Can a disconnected or restarted reader report only the matched, durable responses without treating a partial response or changed frontier as a complete view? |
| Exact local recovery | [Torn history](evidence/nom-torn-history-recovery-native.json), [actual short write](evidence/nom-short-checkpoint-write-native.json), [historical retry](evidence/nom-historical-attempt-recovery-native.json) | Does recovery preserve the source log, bind the exact attempt and refuse a snapshot at a different checkpoint? Does an already recorded attempt replay the original journal state after later changes? |
| Capture and journal selection | [Journal binding](evidence/nom-capture-journal-binding-native.json), [comparison receipt](evidence/nom-capture-comparison-receipt-native.json), [input inventory](evidence/nom-capture-comparison-inventory-native.json) | Can a reviewer reproduce both observations from exactly the retained inputs and detect a change to the chosen source, checkpoint or journal prefix? |
| Delayed recipient credit | [Recipient binding](evidence/nom-delayed-recipient-evidence-native.json), [prior receive placement](evidence/nom-prior-receive-placement-native.json) | Are the payout, signed receive, branch placement and actual recipient credit evaluated under their own evidence? Can a missing or replaced receive be reproduced from the selected views? |

The native cases use retained signed synthetic NoM views, modeled account
placement and local loopback HTTP. Positive same-recipient composition,
hardware power-loss behavior, live NoM execution, canonicality, finality,
hosted CI and independent assessment are open. Application and core remain
**NO-GO**. Report any findings against the selected source and identify
the exercised fixtures and excluded obligations.
