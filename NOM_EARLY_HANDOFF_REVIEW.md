# Early NoM long handoff review

This packet selects the offline evidence for a fixed-recipient NoM swap.
Bob's timing check uses the current view's confirming momentum for the exact
short Unlock. A verified witness and a confirmation timestamp strictly before
`E_short` give the long leg a prospective confirmation window while the
short contract receive is still pending. The long confirmation bound must
be strictly before `E_long`. Entry state, account position and authority
have separate checks.
[Pinned delayed-receive regression](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/zenon/mock/ptlc_delayed_receive_test.go#L54-L123).

## Required decision behavior

| Selected evidence or journal state | Effect on a future handoff policy |
| --- | --- |
| The current authenticated view confirms the exact short Unlock before `E_short`, its witness verifies, and the short receive is pending | The long path must be available when its other checks pass and the confirmation bound is before `E_long`. The policy must allow missing `short_payout` evidence in this case. |
| The short send is displaced or first confirmed at or after `E_short` | Re-evaluate against the selected view. Block a new handoff while the exact send lacks a timely confirmation. |
| The selected execution context contains a verified short receive rejection | Apply the separate rejection policy. |
| The projected long confirmation reaches or exceeds `E_long` | Block a new handoff under this policy. |
| The journal records an unknown handoff outcome | Reconcile the exact retained original and the recorded selection. Reopening the journal leaves delivery unknown. |

The offline review reports the timing evidence separately from short payout,
long entry state, sender position and delivery. A caller applies an authorized
policy to a current authenticated view. The journal records the caller's
selection and grants no action permission.

## Replay a historical short handoff

Add a `short_handoff` object to the
[momentum archive configuration](NOM_RECOVERY_DELTA_REVIEW.md#check-the-archived-placements-without-a-test-overlay).
The command evaluates the exact archived prefix through `end`. Select the
same `agreement` as the resolution review, the `journal` directory, the
exact `journal_checkpoint`, and a `timing_policy` with
`reference_time`, `maximum_age_seconds` and `long_confirmation_seconds`.
Use an independently selected clock for that historical review.

Supply the short `create` and `create_receive` account block captures.
Each capture carries its `path` and exact `sha256`. The optional
`unlock_receive` carries a selected contract receive in the same format.
The reader uses the account-verified short send retained by the journal.
It checks the funding acceptance, the exact confirming momentum, and
the strict short expiry. A supplied and verified receive rejection
selects the separate rejection result. An omitted capture has a null
digest in the report.

The output records the selected journal and capture digests and the
timing assumptions. A stale prefix can retain an exact confirming send
while leaving the long confirmation estimate unavailable. The result
grants no action permission.

Three selected macOS ARM64 tests passed. The archived timing test used
modeled momentum membership and verified synthetic account evidence to
check a timely send, a stale prefix, a changed prefix hash and a selected
receive rejection. The CLI used the retained signed synthetic archive to
check the unobserved funding result, unchanged journal bytes and capture
digest refusal. An original signed NoM devnet window for the short
handoff remains outstanding.
[Native archive handoff verification](evidence/nom-archived-short-handoff-native.json).

The native archive receipt regression uses synthetic fixed-recipient
`Unlock` and `ProxyUnlock` sends confirmed at `E_short - 1`. The direct
send is authorized by the fixed recipient for the signed Create. Both
paths replay a successful contract receive and a method error at
`E_long + 4`. Each receipt preserves the earlier timing result and reports
the later execution under its own policy. The replay checks the selected
account capture receipts and leaves the recovery journal unchanged.
[Native CLI regression](tests/support/signed_handoff.rs).

## Pinned offline evidence

| Review item | Selected revision | Original local coverage |
| --- | --- | --- |
| Send-confirmed timing and receive rejection | `4c04cf8dbc08af8da2cb99f23c43bc31a40f8c0b` | 265 cases across 18 native harnesses |
| Exact short block and branch replacement | `f30273dd9761a4a2c14ef9cbb92fa8026a906efc` | 265 cases across 18 native harnesses |
| Retained sends and sender account progress | `9d0582992c8d7584f7d23771b550adad2976e7a9` | 11 selected native cases |
| Shared-clock comparison receipt | `7849834ca16d260c0b00a424136fd5ff0f4562eb` | 8 selected native cases |
| Retained short receive rejection across captures | `24eb9757f71c71a360f02731fb652f554be845da` | 10 selected native cases |
| Replay an earlier rejection across two omitted receives | `398955bdc27a5ea558581db4f36a0202bc5c620e` | 11 selected macOS ARM64 cases |
| Apply the earlier rejection in the selected head review | `270998532f32fbbf267b9b058bda75e3e36273ac` | 12 selected macOS ARM64 cases |

The [v2 subject manifest](qualification/nom-early-handoff-review-v2.json)
pins the engine and core trees, each original report and the locked workspace.
The two earlier suites used the core at `cc64ecf2efd0d92d82f921b52ffad8390be28052`.
The next two selections used `8ba744e58b14179f23afad08fa34e7dc5bbd4025`.
The terminal selection used `749caa918bae8dbb08163565c111beccb05da745` and
retained the original Cargo metadata from its first build attempt. The
[v1 subject](qualification/nom-early-handoff-review-v1.json) preserves the
earlier four-report selection.
Coverage is given per run because the selections overlap.

The [v3 subject manifest](qualification/nom-early-handoff-review-v3.json)
extends v2 with the two retained-rejection review revisions. The comparison
and head review both accept an independently selected earlier rejection
capture. Each places that evidence against the selected short Unlock context
and binds its source and placement in the receipt. Positive rejection and
rollback cases use modeled momentum membership. A complete matching signed
rejection window remains a runtime evidence requirement.
[Historical fixture discussion](https://github.com/edgepillar/ptlc-research/issues/250#issuecomment-7411489663).

## Verify the retained evidence

Run the checker from the review package with local Git repositories
containing the subject's objects.

```sh
python3 -B qualification/verify_nom_early_handoff.py \
  --version v2 --engine "$ENGINE_REPO" --core "$CORE_REPO"
```

The checker resolves the pinned objects independently of the checked-out
branches. It verifies each report's digest, source projection, lock digest,
platform and successful command records. Use `--object-root "$ORIGINAL_OBJECTS"`
to read original stdout and stderr by SHA-256 from retained storage.
Repeat the option when the objects span multiple stores. This checks the
original test membership and the dependency graph from the original Cargo
metadata. For the terminal report, the checker confirms the restored lock,
the built harness identities and both streams of the earlier failed build.
Raw streams may contain build paths and belong in private custody. Use
`--version v1` to verify the earlier selection.

Use `--dependency-inputs "$PRIVATE_INPUTS"` when the dependency files are
available in the portable `registry/` and `vendor/` layout.
The checker verifies those files against the shared pinned inventory.
[Portable workspace and dependency layout](CROSS_CHAIN_RECOVERY_REVIEW.md#inspect-and-reproduce).

The [v2 check record](evidence/nom-early-handoff-review-v2-check.json) binds
the checker and subject. It records the five original reports, all 120
registry files and 20 vendor archives, and nine refusal checks. The
[v1 check record](evidence/nom-early-handoff-review-check.json) retains the
earlier verification.

Run the v3 checker with the same engine and core Git objects. Add the
original stream roots for the base and follow-on macOS commands and the
Linux baseline when available.

```sh
python3 -B qualification/verify_nom_early_handoff_v3.py \
  --engine "$ENGINE_REPO" --core "$CORE_REPO" \
  --object-root "$MACOS_ORIGINAL_OBJECTS" \
  --linux-object-root "$LINUX_ORIGINAL_OBJECTS"
```

Repeat `--object-root` when the macOS streams span multiple stores. Omit a
root option when those streams are unavailable. The check then reports
`NOT_SUPPLIED` for that stream scope. `--dependency-inputs` accepts the
same pinned archive layout as v2. The Linux success streams belong to
the earlier v2 subject. The separate native Linux checker also verifies
that run's retained failure streams.
[v3 check record](evidence/nom-early-handoff-review-v3-check.json).

### Phase 1 review delta

The [Phase 1 manifest](qualification/phase-one-review-delta-v1.json) selects
the current swap engine, crypto core and public specification snapshots.
It binds the send-only preparation path, the native archive receipt review,
the C ABI case set, and the Vite and WebKit completion comparison. The
manifest also checks that the native and Wasm source projections still match
their tested revisions.

```sh
python3 -B qualification/verify_phase_one_review.py \
  --engine "$ENGINE_REPO" --core "$CORE_REPO" --spec "$SPEC_REPO"
```

Repeat `--object-root` for the retained object directories to check the
original preparation and native test results, the two stock RC3 archive
receipt checks, the C ABI refusal result and both WebKit MIME runs. A check
with Git objects alone reports `NOT_SUPPLIED` for those original results.
The manifest records runtime PTLC scenarios and independent review as
`NOT_ESTABLISHED` and application and core use as `NO_GO`.

## Reproduce the terminal selection

Assemble the locked workspace on `aarch64-apple-darwin` with Rust 1.100.0.
Use the v2 engine and core objects and the three Cargo files linked in its
subject manifest. Run the v2 terminal selection from the workspace root.
For a v3 follow-on revision, select its exact engine commit and use the test
names from that revision's native report in the corresponding harness.

```sh
export CARGO_INCREMENTAL=0
cargo test --offline --locked --release -p ptlc-swap-engine --jobs 2 --lib -- --exact \
  exchange::resolution::review::tests::delayed_short_receive_and_rollback_preserve_the_retained_long_original \
  exchange::resolution::review::tests::explicit_short_receive_rejection_is_distinct_from_a_pending_receive \
  exchange::resolution::review::tests::omitted_short_rejection_stays_in_effect_only_in_the_same_execution_context \
  exchange::resolution::review::tests::post_claim_confirmation_uses_checked_reference_time_and_a_strict_expiry \
  exchange::tests::refuses_success_at_expiry_but_reports_an_observed_method_error
cargo test --offline --locked --release -p ptlc-swap-engine --jobs 2 --bin ptlc-review -- --exact \
  report::tests::handoff_checks_distinguish_short_refund_from_claim_and_long_funding \
  report::tests::report_keeps_a_late_short_receive_and_the_long_bound_distinct
cargo test --offline --locked --release -p ptlc-swap-engine --jobs 2 --test review_cli -- --exact \
  offline_disclosure_timing_is_bound_into_the_review_receipt \
  retained_long_review_binds_the_exact_tail_and_same_view_membership \
  same_source_capture_comparison_replays_each_checkpoint_without_advancing_custody
```

The expected counts are 5 library cases, 2 review binary cases and 3 CLI
cases with zero failures or ignored cases. An independent reproduction
should retain its own source and dependency pins, target, test identities,
exit status and complete streams.

## Linux ARM64 execution

The terminal selection also passed all ten cases in an isolated
ARM64 Linux guest. The engine, core and workspace lock match the v2
manifest. Rust 1.100.0 cross-compiled the selection on macOS ARM64 for
`aarch64-unknown-linux-musl`. Zig compiled the C dependency and the Rust
toolchain's LLD linked the static executables with the Cortex-A53 erratum
flag. The guest booted the pinned Alpine kernel under QEMU TCG with
loopback as its only network interface.

The original guest run passed the seven in-process tests and failed the
three CLI tests because the guest could not open the review executable at
Cargo's recorded path. The successful run installed the same verified
executable at that path and checked its help entry point before running the
selection. The record binds both guest outcomes and the earlier toolchain
failures to their original streams. It covers Linux execution of the
cross-built selection.
[Linux verification record](evidence/nom-early-handoff-linux-arm64.json).
[Rust ARM64 musl target](https://doc.rust-lang.org/rustc/platform-support/aarch64-unknown-linux-musl.html).
[Zig release checksums](https://ziglang.org/download/index.json).

### Native compilation in the Linux guest

An offline QEMU TCG run used Linux-hosted ARM64 musl Rust and Cargo 1.100.0
to build the same locked release selection inside the guest. The Rust and
proc-macro smoke checks passed before Cargo built the three harnesses. All
ten cases passed. The compiled sources and 81-package resolved graph match
the cross-built selection. The guest had only loopback networking.

The guest used Zig 0.15.2 and the GCC runtime from a signed Alpine package.
The launcher selects Cortex-A72 and filters the Cortex-A53 erratum flag
that the pinned Zig driver refuses. This qualification covers that guest
configuration. The run used an 8192 MiB guest with four Cargo jobs and
reused a verified read-only boot image. The result retains the original
streams for earlier failures, including the interrupted two-job build.
[Native Linux verification record](evidence/nom-early-handoff-native-linux-arm64.json).
[Guest init](qualification/nom-arm64-linux-guest-init.sh).

With the original private stream objects, verify this run separately from
the v2 macOS evidence.

```sh
python3 -B qualification/verify_nom_native_linux.py --object-root "$LINUX_ORIGINAL_OBJECTS"
```

The checker validates the original streams, source and lock pins, guest
stages, Cargo graph, harness membership, and prior failure outcomes. An
independent rerun and live-chain behavior remain separate evidence requirements.

### Follow-up Linux ARM64 verification

The follow-up selection compiles engine `f688e18` and core `71edd1c` inside
the isolated Linux ARM64 guest. It combines the sender position and short
send re-inclusion selections from their macOS reports. All 16 selected tests
passed, including the receipt checks, retained rejection and re-inclusion
at the short expiry. The guest tested modeled branch placement around
retained signed blocks.

The selected source layer contains 148 files from the pinned Git trees
and workspace manifests. The guest checks their digests before building.
The original boot capsule and separate compressed source layer reproduce
the exact boot image digest. The first attempt reached compilation and
timed out after 19 minutes. The successful attempt uses the same capsule
and source layer with a longer deadline. Both attempts retain their
original streams.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py \
  --core "$CORE_REPO" --object-root "$ORIGINAL_OBJECTS"
```

The checker binds the selected Git objects, Cargo graph, exact tests and
original output to the follow-up record. Supply the original objects for
the base capsule, source layer, source inventory and both runs. Keep the
raw streams and guest data in private custody.
[Follow-up Linux verification record](evidence/nom-handoff-follow-up-native-linux-arm64.json).

### Zero-amount recovery on Linux ARM64

The next selection compiles engine `ac94600` and core `6a207be` inside the
same offline Linux ARM64 guest. It combines the earlier handoff selection
with the zero-amount admission tests. All 36 selected cases passed across
the engine library, review binary, CLI and three core integration harnesses.
The signed funding fixture stays outside recovery admission, and a valid
Unlock still recovers after the journal is reopened. The selection also
checks exact send re-inclusion, receipt binding and process interruption.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --zero-amount \
  --core "$CORE_REPO" --object-root "$ORIGINAL_OBJECTS"
```

The verifier replays the original guest output against the committed source
and the locked dependency graph. It also matches the recorded source
revision to the macOS amount and consumer evidence.
[Zero-amount Linux verification record](evidence/nom-zero-amount-native-linux-arm64.json).

### Selected handoff on Linux ARM64

The offline guest compiled engine `35b6a0c` and core `f2df2a5` with ARM64
Linux Rust and Cargo 1.100.0. The combined selection passed 39 cases,
covering the preceding zero-amount checks and the selected review receipt.
It checks that the journal only reopens the retained bytes for the recorded
selection, keeps the outcome unknown after process interruption, and includes
the selected checkpoint and receipt digest in subsequent CLI reviews.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --selected-handoff \
  --core "$CORE_REPO" --object-root "$ORIGINAL_OBJECTS"
```

This check verifies the original kernel, boot capsule, source layer and
guest output, the current Git sources and locked dependency graph, and the
exact compiled harnesses and test identities. Raw guest streams and build
paths remain in private custody.
[Selected handoff Linux verification record](evidence/nom-selected-handoff-native-linux-arm64.json).

### Early handoff candidate on Linux ARM64

The same offline guest compiled engine `4ac0392` and core `f2df2a5`.
All 43 selected cases passed. The selection exercises a timely verified
short send with payout still pending, checks the strict long deadline and
receive rejection, and binds the candidate and recorded unknown outcome to
offline CLI receipts.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --handoff-candidate \
  --core "$CORE_REPO" --object-root "$ORIGINAL_OBJECTS"
```

The checker verifies the original guest output, the source and dependency
pins, and the exact union of the prior Linux selection and the candidate's
macOS selection.
[Early handoff candidate Linux evidence](evidence/nom-handoff-candidate-native-linux-arm64.json).

### Signed entry checks on Linux ARM64

Engine `353b401` and core `f2df2a5` passed all 44 selected cases in the
offline guest. The additional CLI case binds a producer-pinned entry patch
window to the candidate receipt. The selection also covers modeled entry
conflicts, conditional anchor snapshot evidence, and the strict deadline.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --handoff-entry \
  --core "$CORE_REPO" --object-root "$ORIGINAL_OBJECTS"
```

The first reservation was refused before the guest started. The completed
run streamed the preserved base capsule and source layer into one bounded,
registered temporary boot image and verified both layer digests. The
checker matches the assembly receipt and the original guest streams to the
same verified inputs.
[Signed entry Linux evidence](evidence/nom-handoff-entry-native-linux-arm64.json).

### Short send successor depth on Linux ARM64

Engine `615816a` and core `f2df2a5` passed all 45 selected cases in the
offline guest. The short-send depth checks exercise an exact confirming
momentum, an unchanged pending receive across a successor, and a replaced
momentum at the same height. The candidate still has a strict deadline
when the optional successor threshold is met.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --short-send-depth \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

The depth run retains its own source layer and command streams. The earlier
read-only boot capsule and kernel remain available by their original digests.
[Short send depth Linux evidence](evidence/nom-short-send-depth-native-linux-arm64.json).

### Per-view short send depth on Linux ARM64

Engine `ab4fb90` and core `f2df2a5` passed all 46 selected offline cases.
The comparison measures the exact short Unlock's confirming momentum
against each capture's verified tip. It covers reconfirmation on a
replacement branch and reports depth as unobserved when the capture
exceeds its age bound.
The receipt binds the depth threshold and reports both captures' results.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --capture-short-send-depth \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

The checker matches the original guest streams, the source overlay and boot
assembly records, and the exact union of the prior Linux selection and
the per-view macOS selection.
[Per-view short send depth Linux evidence](evidence/nom-capture-short-send-depth-native-linux-arm64.json).

### Recorded handoff receipt on macOS and Linux ARM64

The selected source is engine `867af2f1029d7c527e39b8ad8d0762b101ca2b77`
and core `f2df2a5832f2d3bae7f7fcd723899518e05037a5`. The macOS selection
passed 22 cases. The offline Linux guest passed the 47-case union with the
preceding Linux selection. The tests exercise a read-only journal check
with the original capture stores unavailable. It matches the canonical
receipt and exact long original to the recorded selection at an independently
retained current journal checkpoint. It rejects a stale checkpoint, a
mismatched view or original, and a different receipt digest. A matched
record reports `handoff_outcome_unknown` and `action_permission: none`.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --handoff-receipt-link \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

Provide the original private object stores, including the retained macOS
command streams. The checker verifies both platforms' actual command exits,
complete streams, locked workspace, built harnesses and exact test identities.
For an independent rerun, use the pinned [workspace layout](CROSS_CHAIN_RECOVERY_REVIEW.md#inspect-and-reproduce)
and select the cases named in the reports below. Record the actual results,
platform and toolchain. Authority to disclose, successful delivery and
independent assessment require separate evidence.
[macOS receipt evidence](evidence/nom-handoff-receipt-link-native.json).
[Linux receipt evidence](evidence/nom-handoff-receipt-link-native-linux-arm64.json).

Reviewers with only the Git objects can verify the source inventory and
receipt bindings at the exact evidence revision.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --handoff-receipt-link \
  --core "$CORE_REPO" --source-only fddf7a383a453dfb8739c6fe1678e65c14acf94e
```

This mode reads the committed evidence and builds the source inventory from
the selected Git objects. Its test counts are the counts declared by the
receipts. Both original-stream fields report `NOT_SUPPLIED`. An independent
rerun or examination of the original streams requires the corresponding
build inputs or archived objects.

### Timing policy of a recorded handoff

Engine `8495491cf91a6f4fda48e12f43987fa38bf9a497` and core
`f2df2a5832f2d3bae7f7fcd723899518e05037a5` passed 22 selected cases on
macOS ARM64 and 47 on the offline Linux ARM64 guest. The saved-receipt
check verifies the recorded view age limit, successor threshold, long
confirmation budget and optional short-send successor threshold against
the supplied review configuration. The regression changes each of those
settings and also checks refusal when the long budget is absent.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --handoff-receipt-policy \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

With the two Git repositories alone, use `--source-only "$EVIDENCE_REVISION"`
in place of the object-root arguments. Select the exact commit containing
the Linux evidence below. Source-only verification checks the inventory
and reports the declared test counts. Original command streams and an
independent rerun require separate evidence.
[macOS timing policy evidence](evidence/nom-handoff-receipt-policy-native.json).
[Linux timing policy evidence](evidence/nom-handoff-receipt-policy-native-linux-arm64.json).

### Replay after the journal and view history advance

Engine `0e1916ab6d61f283053c0a364b18b1a38b16657f` and core
`f2df2a5832f2d3bae7f7fcd723899518e05037a5` passed 25 selected cases on
macOS ARM64 and 50 on the offline Linux ARM64 guest. The replay case
records a handoff, appends a shorter view and reproduces the exact
earlier receipt under shared locks. It refuses a stale journal pin, a
later required checkpoint, altered report inputs and an unavailable
view archive. The saved journals and archives stay byte-identical.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --handoff-receipt-replay \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

The checker verifies both platforms' original command streams. With the
two Git repositories alone, `--source-only "$EVIDENCE_REVISION"` checks
the source inventory and receipt bindings at the commit containing the
Linux evidence. A replay match continues to report an unknown handoff
outcome with no action permission.
[macOS historical replay evidence](evidence/nom-handoff-receipt-replay-native.json).
[Linux historical replay evidence](evidence/nom-handoff-receipt-replay-native-linux-arm64.json).

### Outcome of the recorded long handoff

Engine `eef478fac7330324d8f8e9117def10af54c13d06` and core
`f2df2a5832f2d3bae7f7fcd723899518e05037a5` passed 26 selected cases on
macOS ARM64 and 51 on the offline Linux ARM64 guest. The report-level
case checks modeled placements with a payout that stays in view while
recipient credit leaves it. It also refuses a different block hash or
confirming momentum. The CLI case binds the report to a selected handoff
and refuses the option before that record exists. The original macOS
build failure and its streams remain preserved beside the corrected run.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --handoff-outcome \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

The checker verifies both platforms' original command streams, including
the earlier macOS build failure. The `--source-only` mode verifies the
source inventory and reports the declared test counts from the evidence
commit. Account-pool frontier, finality and action permission remain
outside this report's evidence.
[macOS outcome evidence](evidence/nom-handoff-outcome-native.json).
[Linux outcome evidence](evidence/nom-handoff-outcome-native-linux-arm64.json).

### Preflight against separately selected pins

Engine `3f13ca8a8ba1e5d1c4b6d21d8e1b1f6a22fc8cc8` and core
`f2df2a5832f2d3bae7f7fcd723899518e05037a5` passed 28 selected cases on
macOS ARM64 and 53 on the offline Linux ARM64 guest. The CLI case
replays a saved receipt at independently selected pins and withholds the
handoff selection when its evidence is incomplete. It refuses changed
time, view, timing policy, receipt digest, report inputs and a journal
that advanced beyond the selected checkpoint. The selection rule also
has a unit case with modeled signed-entry statuses.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --handoff-preflight \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

The checker matches both original platforms' command streams. With Git
objects alone, use `--source-only "$EVIDENCE_REVISION"` to check the
source inventory and reported counts at the commit containing the Linux
receipt. The preflight result is scoped to the selected view. Its
account-pool frontier is unestablished and its action permission is
`none`.
[macOS preflight evidence](evidence/nom-handoff-preflight-native.json).
[Linux preflight evidence](evidence/nom-handoff-preflight-native-linux-arm64.json).

### Record a fresh, verified selection

The offline recorder replays the receipt against separate pins. It holds
an exclusive journal lock and a shared, producer-pinned history lock when
checking the two exact tails and syncing the receipt digest. The returned
checkpoint identifies an unknown outcome and carries no permission to
disclose the retained original. An interruption may leave the frame
durable, so inspect the journal before any retry.

Engine `cd1c22b7246540db223d2cc4b041818481224f30` and core
`f2df2a5832f2d3bae7f7fcd723899518e05037a5` passed 29 selected cases on
macOS ARM64 and 54 on the offline Linux ARM64 guest. The storage test uses the
retained synthetic original and producer-pinned history together with
a modeled selection. It refuses an earlier view, an earlier view
selected through a historical reader, different producer or original
identities, and a duplicate record. The alternative history writer is
excluded by the shared guard. Reopening recovers the receipt link and
unknown outcome. The CLI tests use retained captures and show refusal
when preflight is incomplete or the journal has already advanced. A
complete signed positive fixture for the CLI remains an evidence need.
[macOS recording evidence](evidence/nom-handoff-selection-record-native.json).
[Linux recording evidence](evidence/nom-handoff-selection-record-native-linux-arm64.json).
[Positive early-recovery fixture request](https://github.com/edgepillar/ptlc-research/issues/250#issuecomment-7424511601).

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --handoff-selection-record \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

The checker matches both platforms' retained command streams and validates
the exact source projection. With Git objects alone,
`--source-only "$EVIDENCE_REVISION"` verifies the inventory and reports
the evidence's test counts.

### Inspect the journal after a lost recording response

The offline inspection checks the exact receipt digest, the pre-write
checkpoint and the retained long original under a shared journal lock.
It distinguishes a matched complete frame, a journal that ends at the
pinned pre-write checkpoint, and a verified prefix with trailing bytes.
The report carries the inspected file digest and grants no action permission.
An older restored copy can end at the same pre-write checkpoint. An
independently retained newer checkpoint is still required when available.

Engine `54e31c1b1572e285f4801995b7805cef0a15d146` and core
`f2df2a5832f2d3bae7f7fcd723899518e05037a5` passed 31 selected cases on
macOS ARM64 and 56 on the offline Linux ARM64 guest. The CLI test models a lost
write reply by inspecting the synthetic journal using only the original
pins and receipt. It covers absence, a complete match, an exclusively held
journal, a frame missing its last byte, a newer independent checkpoint,
a different selected digest, a legacy frame and a corrupt complete frame.
The configured capture and view archives are unavailable in that case.
[macOS inspection evidence](evidence/nom-handoff-selection-inspection-native.json).
[Linux inspection evidence](evidence/nom-handoff-selection-inspection-native-linux-arm64.json).

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --handoff-selection-inspection \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

The checker matches the original test streams and the source inventory.
With Git objects alone, use `--source-only "$EVIDENCE_REVISION"` to
verify the source projection and read the reported test counts.

### Compare one recorded handoff across retained views

The same-source capture comparison can pin the exact handoff selection to
both replays. The current capture must retain its journal checkpoint. The
report shows the exact long Unlock in each view and checks the placement of
its earlier contract receive, payout and signed recipient receive in the
current view when available. This includes earlier method-error receives
whose headers are absent from the new capture. A placement is evidence
within the selected momentum window. Current execution, transport and
finality remain separate.

Engine `784707072fb086c66a8a2deae8f18725f1c0e5e8` and core
`f2df2a5832f2d3bae7f7fcd723899518e05037a5` passed 33 selected cases on
macOS ARM64 and 58 on the offline Linux ARM64 guest. The CLI test compares signed
view snapshots across a shorter prefix, binds the recorded selection to
the comparison receipt and refuses a mismatched pin or a current manifest
without a journal checkpoint. It holds both stores read-only. A separate
model checks the exact earlier payout and method-error receive headers
against inclusion, rollback and replacement. The first macOS run captured
the same prefix on both sides of the CLI test. Its original failure streams
remain linked from the corrected run.
[macOS recorded-handoff comparison evidence](evidence/nom-recorded-handoff-comparison-native.json).
[Linux recorded-handoff comparison evidence](evidence/nom-recorded-handoff-comparison-native-linux-arm64.json).

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --recorded-handoff-comparison \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

The checker matches the original native streams, including the earlier
failure, and verifies the tested source projection. With Git objects alone,
`--source-only "$EVIDENCE_REVISION"` verifies the source projection and
reports the recorded counts.

### Recheck a retained outcome after repeated omissions

An independently selected earlier capture can supply a verified long
Unlock receive that both later captures omit. The replay requires the
same recorded handoff journal tail and a source view strictly earlier
than the pair. It reports the source's verified outcome and checks the
exact send, contract receive, payout child and signed recipient receive
where available in each later view. Receive placement alone supplies
no current execution or action authority.

Engine `3278cdb2aaae88a77ff28b22b967cad349f8000c` and core
`f2df2a5832f2d3bae7f7fcd723899518e05037a5` passed 35 selected cases on
macOS ARM64 and 60 on the offline Linux ARM64 guest. The model uses retained
synthetic account blocks with modeled momentum windows. It compares
omitted payout evidence after a rollback and omitted method-error
evidence after replacement. The receipt test binds the source and the
two placements. The CLI refuses a source without a verified outcome,
an out-of-order source, and a source selection without handoff pins.
[macOS retained handoff outcome evidence](evidence/nom-retained-handoff-outcome-native.json).
[Linux retained handoff outcome evidence](evidence/nom-retained-handoff-outcome-native-linux-arm64.json).

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --retained-handoff-outcome \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

The checker matches the original native streams and verifies the source
projection. With Git objects alone, `--source-only "$EVIDENCE_REVISION"`
verifies the source inventory and reports the recorded counts.

### Reconcile the retained outcome with a later verified capture

The optional reconciliation evaluates the retained execution in both
selected views. It requires the exact earlier send-confirming momentum
and the exact receive placed after that send. A verified payout parent
commits its child. If the selected view includes a child at that account
position, it must match the committed child and the parent's momentum.
A fresh capture can verify the same Unlock execution, including credit
evidence added later. A different verified Unlock outcome or a reclaim
that conflicts with the retained payout context is reported explicitly.
The receipt carries the observations and the classification with no
action permission.

Engine `906633fdc684522d064a519b95ae6dfa5a737c87` and core
`f2df2a5832f2d3bae7f7fcd723899518e05037a5` passed 36 selected cases on
macOS ARM64 and 61 on the offline Linux ARM64 guest. The modeled cases cover the
same payout after reinclusion, a method error on a replacement view, and a
payout versus reclaim conflict. They also cover a changed send confirmation,
a receive at the send's height, and a displaced or separately included
payout child. The CLI verifies that a disabled option keeps the existing
receipt bytes and refuses reconciliation without a retained source.
[macOS retained handoff reconciliation evidence](evidence/nom-retained-handoff-reconciliation-native.json).
[Linux retained handoff reconciliation evidence](evidence/nom-retained-handoff-reconciliation-native-linux-arm64.json).

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --retained-handoff-reconciliation \
  --core "$CORE_REPO" --object-root "$LINUX_DEPTH_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

The checker matches the original native streams and verifies the source
projection. With Git objects alone, `--source-only "$EVIDENCE_REVISION"`
verifies the source inventory and reports the recorded counts.

## Receipt chain verification

The [pinned receipt chain](qualification/nom-handoff-receipt-chain-v1.json)
binds the ten macOS and Linux report pairs from saved receipt linking
through retained outcome reconciliation. The short-send depth report is
the initial digest link. Each pair is checked at its evidence commit and
at the terminal engine revision `8131fb8dbbc4f57bdb2217e52b236476cf44a31c`.
The checker verifies the ancestry, engine and core tree pins, test inputs,
and the digest link to each preceding Linux report.

```sh
python3 -B qualification/verify_nom_handoff_receipt_chain.py --core "$CORE_REPO"
```

This mode reads pinned Git objects and reports both original-stream fields
as `NOT_SUPPLIED`. To verify archived streams, repeat `--object-root` for
the retained object directories. This also checks the recorded failed
attempt streams where present. A missing or mismatched required object
fails the archive check. The short-send depth anchor is checked as a
report digest link. Test counts are per receipt and overlap across runs.
The output includes the manifest SHA-256 for matching a review to the
selected evidence. Independent review of the engine remains open.

## External review of the frozen reference

`mrstockholmz` reported source review and execution at frozen reference
`439d91be34135b6d4eaea70c89d0af5b8d76faed` and go-zenon
`e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254`. The eight Python recovery tests
passed on Python 3.13. The pinned delayed-receive test passed on Go 1.27.4.
The review confirms that the frozen reference retains the early completion
and still waits for the short receive before admitting the long attempt.
It also confirms that NoM uses the short send's confirming momentum for
the delayed receive. This resolves the evidence request on the frozen
timing limitation.
[External assessment](https://github.com/edgepillar/ptlc-research/issues/250#issuecomment-7417159714).

The upstream mock case uses an Ed25519 point with an unrestricted entry
destination. Its negative case rejects an auto-generated receive with an
incorrect momentum acknowledgment and preserves the entry. The fixed-recipient
profile requires a signed window with a confirmed contract receive that
rejects the Unlock.
[Delayed-receive test inputs and assertions](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/zenon/mock/ptlc_delayed_receive_test.go#L54-L123).

The reviewer proposed measuring confidence in the short send from its exact
confirming momentum. `minimum_short_send_successors` now binds that optional
threshold and the exact confirmation's selected-view depth to the review
receipt. The long confirmation budget still uses a time bound strictly
before the long expiry. Independent assessment of the swap engine remains
open.
[Native short send depth verification](evidence/nom-short-send-depth-native.json).

## Questions for independent review

The [public handoff policy review](https://github.com/edgepillar/zenon-ptlc-spec/issues/5)
covers the application prerequisites around the first handoff. The
implementation review uses the pinned engine evidence in this packet.

- Can the caller establish the current approved view, producer selection
  and exact short Unlock independently of the capture under review?
- Do the send-time cutoff and strict long bound stay sound when contract
  receive is pending, later rejected, or observed after the long expiry?
- Does an omitted short receive retain its rejection only when the exact
  receive and its send-confirming momentum remain in the selected view?
- Can a displaced send or a higher observed sender account position be
  mistaken for eligibility to hand off the retained long original?
- Does recording refuse a stale selection if either log advances between
  replay and the lock acquisition? Can the caller resolve a lost command
  reply from the recorded receipt link and journal state?
- Does a future integration retain exact original bytes and durably record
  an unknown outcome before handing them off? Can it reconcile that
  outcome after a view change without replacing the original?
- Does the caller verify the selected receipt against its current evidence
  before the first handoff? Can it distinguish reading the already retained
  bytes after restart from a fresh decision to disclose them?

The branch-replacement and higher-account-position tests use modeled
momentums around retained synthetic account blocks. The receipt tests use
retained producer-pinned views. The isolated RC3 candidate now supplies
signed delayed and rejected receive windows for the fixed-recipient
signature-lock profile. The delayed receive paid after long expiry.
The expired send produced a method error with zero payouts.
[Live v1a receive evidence](evidence/rc3-v1a-live-receive-boundaries.json).
Upstream's `PT-8` exercises a fixed destination with a secp256k1 scalar
lock. It checks both payout via `ProxyUnlock` and direct Unlock calls
that reach a failed contract receive. The current recovery profile uses
a fixed-recipient BIP340 signature lock and direct Unlock. Its replay
needs the original signed momentum windows and independently
selected anchor and producer references. The signed receive records the
failure status. Re-execution on the pinned RC3 state reproduced the
committed receives and identified `ErrExpired` for the rejected send.
[RC3 VM replay evidence](evidence/rc3-v1a-receive-vm-replay.json).
The upstream standard test run omits the `e2e` build tag and has no attached
artifacts for this fixture.
[Pinned upstream end-to-end case](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/test/e2e/ptlc_test.go#L194-L208).
[Upstream test run](https://github.com/zenon-network/go-zenon/actions/runs/46614224368).

Account-pool frontier, mainnet execution, operator authority, canonicality,
finality and independent assessment remain open. Application and core
remain **NO-GO**.
