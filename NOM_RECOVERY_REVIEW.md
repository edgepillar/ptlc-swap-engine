# Fixed-recipient NoM recovery review

This package supports an independent review of the offline observation,
recovery journal, and retained long-send review for one fixed-recipient NoM
swap. The application and core dispositions are **NO-GO**.

## Source selection

| Component | Selected revision |
| --- | --- |
| Engine candidate | `0358ca7ed6c4843d925d27290414b9f08ca124ad` |
| Earlier entry-handoff candidate | `ae5a229068b14e7938b57ea4c0e9172158127132` |
| Earlier shared-state candidate | `f46049fcca3c360256aa95c1484d234bc0d7e806` |
| Earlier reclaim-lock candidate | `e6b9f11121a15f75746757696fa7ac7d1e8507c6` |
| Earlier anchor-snapshot candidate | `ca57556d54d97eea19f04c51a4a4f799d9e87ba8` |
| Earlier entry-patch candidate | `b968be4053b412a7d4b91ca2f38186daf22a9214` |
| Earlier signed-patch candidate | `8fe76de13fdef9c1435ab17cd659efed6d4febac` |
| Earlier frontier-entry candidate | `0d03e37b99aa2713c9b7f44d6584a1bb1ce0090b` |
| Earlier handoff-evidence candidate | `8896bdcd35d2ba51b026d025579981b7b45b3038` |
| Earlier account-context candidate | `b97f3ebe0c999503feaa39bda6aaf6ebed164898` |
| Earlier delayed-receive candidate | `e6da3af7149024c60d38982c80cd5458c5e8aa90` |
| Earlier signed-view candidate | `7f49214c504aaa1929a5cb15ebcab30d65538dfd` |
| Earlier complete native regression | `a7a7dcbb09a5a4faabbd10a3b0b97fb9781d6478` |
| Rust verification core | `1eb0deb25d7c6b8bbdd37ba9a246920bd7cf7f58` |
| Earlier Rust verification core | `7680da431a02f04fdaf0cb0edd8943a0a8bc816b` |
| Node source reference | [go-zenon RC3 `d44923b`](https://github.com/zenon-network/go-zenon/tree/d44923bb3407adb8fe7649d33e6b4e47af861cd7) |

The [dev source comparison](evidence/go-zenon-dev-source-delta.json) records
an adjacent-runtime delta at `e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254`.
Independent qualification of that revision remains open.

## Evidence and acceptance checks

| Boundary | Existing evidence | Independent acceptance check |
| --- | --- | --- |
| Early short witness | [RPC witness](evidence/nom-rpc-witness.json), [retained scan replay](evidence/scan-receipt-crash-frozen-dependency-check.json) | Recheck the exact selected account bytes, agreement, public witness, and receipt digest. Establish the observer's authority separately from the retained response. |
| Durable transition order | [Four process termination cuts](evidence/recovery-transition-crashes-frozen-dependency-check.json), [persistence failure](evidence/state-after-persistence-frozen-dependency-check.json) | Confirm that the charge is synced before recovery, the completion before return, and the handoff record before releasing the long original. Verify that an unresolved charge remains unknown on reopen. |
| Partial writes and restored copies | [Actual partial write](evidence/real-partial-journal-write-frozen-dependency-check.json), [diagnostics](evidence/journal-required-digest-frozen-dependency-check.json), [journal comparison](evidence/journal-comparison-frozen-dependency-check.json) | Recheck torn-frame refusal and retained bytes. Verify rollback detection with a checkpoint held outside the restore boundary. Record the host and filesystem used for durability tests. |
| Long original identity | [Long original review](evidence/long-original-review-frozen-dependency-check.json) | Bind the exact SHA-256 and NoM block hash to the signed original, journal tail, and recovery phase before considering an external handoff. |
| Signed view comparison | [Original interrupted run](evidence/long-view-review-partial.json), [completed CLI harness](evidence/long-view-cli-resume.json), [clean Cargo regression](evidence/long-view-clean-cargo.json) | Confirm exact membership in independently selected producer-pinned views, including loss or replacement at the same account position and retention of the journal handoff phase. Establish producer eligibility and the status of the selected views separately. |
| Contract execution and settlement | [Combined resolution review](evidence/nom-resolution-custody.json) | Establish canonicality, finality, matching receive execution, and payout from independent chain evidence for the selected deployment. |
| Delayed short receipt and rollback | [Delayed-receive regression](evidence/delayed-receive-rollback-native.json) | Reproduce the strict long expiry, loss of the observed claim on rollback, and durable retention of the selected long original. Qualify a separately selected transcript with matching signed account and momentum records. |
| Long original account context | [Account-context regression](evidence/long-account-context-native.json) | Verify the predecessor hash authenticated by the selected original and compare its membership and the signed acknowledgment across the selected views. Verify current account state separately. |
| Long handoff evidence checks | [Handoff evidence regression](evidence/long-handoff-evidence-native.json) | Reproduce the separate outcomes for short refund, payout depth, long funding, expiry and uncertain handoff. Independently assess the current entry and authority before any external action. |
| Retained frontier entry capture | [Earlier native regression](evidence/frontier-entry-capture-native.json) | Recheck the pinned RPC exchange and all long terms. Establish the entry's chain-state binding through independent evidence. |
| Signed momentum patch window | [Earlier native regression](evidence/signed-momentum-patch-native.json), [retained patches](fixtures/nom_momentum_patch_v1.json) | Verify the complete ordered window against independently selected producers. Establish source authority, canonicality and finality. |
| PTLC entry state | [Earlier native regression](evidence/entry-patch-window-native.json) | Verify the exact storage key, fixed-recipient terms and companion reclaim-lock state. |
| PTLC anchor snapshot replay | [Earlier native regression](evidence/entry-anchor-snapshot-native.json), [retained snapshots](fixtures/nom_momentum_snapshot_v1.json) | Qualify the selected snapshot's authority and completeness independently. Check the frontier and source selection, then verify the entry and subsequent changes at the selected tip. |
| PTLC reclaim lock | [Earlier native regression](evidence/reclaim-lock-state-native.json) | Recheck the companion key at the selected entry and tip. Establish the reclaim path, actor, time bound and any required signature separately from the stored lock. |
| Cross-source PTLC storage | [Earlier native regression](evidence/shared-entry-state-native.json) | Verify both archive selections, compare at the full shared momentum ID and qualify each snapshot and source independently. |
| Long entry at handoff review | [Earlier native regression](evidence/entry-handoff-state-native.json) | Check the current entry write, deletion or uncertainty at the selected head. Independently qualify the source and any snapshot, validate the exact Create receive and reclaim policy, and verify the time budget. |
| Exact Create write | [Current native regression](evidence/exact-create-state-native.json), [retained account patch](fixtures/nom_long_create_native_patch_v1.json) | Match the expected entry bytes to an authenticated write at the receive momentum. The retained native account patch qualifies the byte layout. Chain selection and current state require separately established momentum evidence. |

Use [the recovery transitions](src/lib.rs), [journal framing and storage](src/log.rs),
[view history](src/view_history.rs), and [CLI review](src/bin/ptlc-observe/main.rs)
as code entry points. The expected phase after replay depends on the last
durable event.

| Last event | Expected journal phase | Recovery behavior |
| --- | --- | --- |
| Short charge | `RecoveryOutcomeUnknown` | Retains the exact admission and refuses another extraction. |
| Long completion | `LongCompletionRetained` | The same admission can return the stored completion. |
| Long original | `LongOriginalRetained` | Preserves the selected encoding and requires an explicit handoff. |
| Handoff | `HandoffOutcomeUnknown` | The exact original remains available for explicit handoff review. The phase expresses uncertainty about the external outcome. |

## Native reproduction

Use the source revisions above and the [portable Cargo workspace manifest](qualification/Cargo.workspace.toml),
[unchanged Cargo lockfile](qualification/Cargo.workspace.lock), and
[projected core manifest](qualification/ptlc-crypto-core.Cargo.toml).
Verify their SHA-256 values against the
[portable resolution receipt](evidence/portable-cargo-resolution.json).
Check the selected engine and core trees against the current native regression receipt
listed above. The earlier [clean native evidence](evidence/long-view-clean-cargo.json)
keeps its original source selection.

Stage the inputs in private managed scratch. Keep patched crates and Git
dependencies outside the workspace directory to preserve Cargo membership.

```text
bundle/
  cargo_graph.py             from qualification/cargo_graph.py
  workspace/
    Cargo.toml               from qualification/Cargo.workspace.toml
    Cargo.lock               from qualification/Cargo.workspace.lock
    ptlc-crypto-core/        pinned core, with Cargo.toml from the projection
    ptlc-swap-engine/        pinned engine source and its synthetic fixtures
  vendor/
    <crate>-<version>/      each patched registry archive
    musig2/                 pinned musig2 tree
    secp256kfun/            pinned secp256kfun tree, including schnorr_fun/
```

The [locked source audit](evidence/locked-source-input-audit.json) lists
the 18 patched registry archives, the two Git source archives, and the
44 registry archives used to seed the private Cargo cache. Verify each
registry archive against its audited SHA-256. Verify each retained Git
archive against its SHA-256 and unpack its source tree under the named
vendor directory. A reconstituted tree from the pinned Git revision can
be checked by hashing the compact JSON map of relative POSIX file paths
to file SHA-256 values with keys sorted and ASCII escaping. Compare that
digest against the audited `source_tree_sha256`.

Provision a private Cargo cache with the pinned registry archives and
the corresponding registry index entries. Set `CARGO_HOME` to that cache
and select the recorded Rust toolchain. Keep raw command output private
and record each exit and stream's completeness. From `bundle/workspace`,
run the following commands, checking the Cargo exit before reading its output.
Use the graph checker from the qualification package.

```sh
cargo metadata --offline --locked --filter-platform aarch64-apple-darwin --format-version 1 > ../cargo-metadata.json
python3 ../cargo_graph.py < ../cargo-metadata.json
```

The normalized result should match the portable resolution receipt,
including the 65 package identities, 129 dependency edges, and the
SHA-256 covering the enabled features, dependency aliases and kinds,
target predicates, workspace membership, and resolved root. Check the
lockfile digest again after resolution.

Use a fresh private build target for the native suite. Set the offline
test transport to the recorded curl implementation through
`PTLC_TEST_CURL`. Record the executable digest and platform. The
[original environment check](evidence/nom-incomplete-scan.json) records
the curl digest used for the retained suite.

```sh
cargo test --offline --locked --release --tests -p ptlc-swap-engine --jobs 2 -- --test-threads=4
cargo test --offline --locked --release -p ptlc-crypto-core --features nom-original,musig2 --test nom_original --jobs 2
```

Use the retained signed synthetic fixtures and the documented loopback test
transport. Preserve the original command streams with completeness and
digest records. Run the CLI cases for the same archived view, shorter signed
history, and reversed checkpoint order. Test the operational failure paths
on the declared platform and filesystem.

The original candidate run completed 126 cases before a storage stop.
The [CLI continuation](evidence/long-view-cli-resume.json) completed all 25
CLI cases using the retained executable. The [clean locked Cargo run](evidence/long-view-clean-cargo.json)
then completed all 151 cases on `aarch64-apple-darwin` with a fresh build
target. The original command exited zero with complete streams. The
post-command evidence collector failed, and its task outcome is preserved
alongside a separate reconciliation of the test result.

The [portable native regression](evidence/portable-cargo-native-regression.json)
rebuilt the relative-path package with a fresh build target and a fresh Cargo
home seeded with the audited registry archives and index entries.
All 151 named cases matched the earlier run across the same five harnesses.
Three binary harnesses contained zero cases. Cargo exited zero with complete
streams and the lockfile digest matched after the run. The evidence collector
expected three harnesses and failed after Cargo completed. The original failed
task and command streams are preserved. A separate readback verified every
harness summary, test name, and retained input pin.

The earlier delayed-receive candidate rebuilt the portable inputs and passed
166 native cases on `aarch64-apple-darwin`. Its combined regression
uses retained signed account blocks with modeled momentum views. The short
receive appears at the long expiry and becomes unobserved after rollback.
The selected long original and unknown handoff phase stay retained. The
account-context candidate passed 168 engine cases and four focused core original
cases on the same platform. It checks an exact predecessor replaced at the
same account position and a signed acknowledgment lost on a modeled fork.
The earlier handoff-evidence candidate passed 169 cases on that platform.
The frontier-entry candidate passed 172 cases, including the exact
frontier entry capture, mismatched terms, and unchanged funding-evidence
disposition after a terms match. The signed-patch candidate passed 176
cases on the same platform. Those tests cover a signed window with a
nonempty patch and an empty successor, an exact write and delete, missing
or reordered patches, changed bytes, and malformed operation records. The
same pinned core supplies the four original-wire cases from the account-context
run. Independent reviewer acceptance remains open.

The entry-patch candidate passed 179 cases on the same platform. The native
suite derives the RC3 PTLC entry key and verifies a delete in the first
retained signed patch. A synthetic ABI value covers the exact write
comparison, including the fixed destination and point lock. The CLI test
replays the signed patch window into a receipt and rejects changed bytes
even after the local file digest is updated. The first compile failed in
two test closures. The original command streams and source tree are pinned
in its receipt. The completed regression used the corrected source.

The anchor-snapshot candidate passed 181 cases on the same platform. The captured
synthetic native dump contains two PTLC entries at the selected anchor. Full
replay verified the long terms of one entry through the signed tip and the
deletion of the other. An anchor-only view checked the surviving entry
against the exact dump from the first signed successor. A separate byte
comparison against both retained successor checkpoints reproduced the PTLC
storage prefix. The CLI receipt binds snapshot bytes to the selected source,
chain and anchor. Tests refused a different source, a different frontier with
a matching digest, a missing successor patch, and noncanonical snapshot
records.

The reclaim-lock candidate passed 183 cases on the same platform. One replay
checks the `PtlcInfo` and companion `PtlcReclaimLock` keys together. The
preserved synthetic snapshot shows the companion key absent, and the signed
patches carry that state forward. Patch-only review of the same archive
reports the key as unobserved. Synthetic lock values exercise both supported
point types, a later deletion, and noncanonical encodings. The optional
receipt field reports the applicable evidence source and momentum.
[RC3 reclaim-lock storage and key](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/definition/ptlc.go#L255-L305).
[RC3 reclaim completion requirements](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L662-L705).

The shared-state candidate passed 185 cases on the same platform. The comparison
selects storage facts at the last common momentum before comparing the two
sources. The native CLI control uses a signed prefix and extension with
synthetic snapshot records. Equal entry bytes match, and two BIP-340
reclaim-lock records with different key bytes disagree. Withholding one
snapshot leaves the corresponding state unobserved. A separate regression
verifies that a later deletion leaves the earlier common state available
for comparison.

The entry-handoff candidate passed 187 cases on the same platform. The opt-in
handoff audit includes entry state, its exact momentum match to a verified
Create receive, companion reclaim-lock state, and the confirmation budget.
The tests distinguish a different momentum at the same height, a signed
deletion, and conditional snapshot evidence. The CLI control reports a
reference time at expiry even without a selected short-claim proof. These
checks preserve the separate funding and settlement observations and carry no
action authority.
[Pinned Create receive storage behavior](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L285-L315).
[Pinned Unlock expiry comparison](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L413-L424).

The current candidate passed 188 cases on the same platform. It compares the
expected canonical entry bytes at the exact verified Create receive
momentum, then reviews present state separately. The retained native
384-byte account patch contains the expected entry. The regression changes
the RPC `changesHash` field while preserving the checked account identifier.
The account hash omits that field. The funding link uses the independently
checked signed momentum patch. The supplied Create fixture has no matching
signed momentum patch. The first build failed on private type visibility
in the CLI, and the original source and streams remain pinned in the receipt.
[Pinned account hash fields](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/nom/account_block.go#L241-L280).

The selected corpus still lacks a positive PTLC write commitment. The
snapshot route requires independent qualification of the export's authority
and completeness before the replay can serve as chain-state evidence. It
conveys no action authority.
[Account store namespace](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/momentum/ledger_store.go#L28-L43).
[Storage prefix](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/account/keys.go#L5-L13).
[PTLC key derivation](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/definition/ptlc.go#L343-L369).

## Review handoff

Record the reviewer, source revisions, toolchain, platform, evidence digests,
and an explicit disposition for each boundary. Confirm reviewer independence
from implementation and custody. Identify any unverified assumptions for
observation authority, producer eligibility, finality, receive execution,
and payout. Keep the deployment disposition at **NO-GO** until the applicable
independent gates are satisfied.
