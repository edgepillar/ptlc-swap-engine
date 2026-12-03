# Fixed-recipient NoM recovery review

This package supports an independent review of the offline observation,
recovery journal, and retained long-send review for one fixed-recipient NoM
swap. The application and core dispositions are **NO-GO**.

## Source selection

| Component | Selected revision |
| --- | --- |
| Engine candidate | `7f49214c504aaa1929a5cb15ebcab30d65538dfd` |
| Previous complete native regression | `a7a7dcbb09a5a4faabbd10a3b0b97fb9781d6478` |
| Rust verification core | `7680da431a02f04fdaf0cb0edd8943a0a8bc816b` |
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

Obtain the approved offline workspace manifest, lockfile, and source inputs
identified by the [locked source audit](evidence/locked-source-input-audit.json).
Check the source revisions, the lock and manifest SHA-256 values, the build
target, and the dependency inputs. Provision a private managed scratch area
and record the Rust toolchain version and actual command exit.

```sh
cargo test --offline --locked --release --tests -p ptlc-swap-engine -- --test-threads=4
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

## Review handoff

Record the reviewer, source revisions, toolchain, platform, evidence digests,
and an explicit disposition for each boundary. Confirm reviewer independence
from implementation and custody. Identify any unverified assumptions for
observation authority, producer eligibility, finality, receive execution,
and payout. Keep the deployment disposition at **NO-GO** until the applicable
independent gates are satisfied.
