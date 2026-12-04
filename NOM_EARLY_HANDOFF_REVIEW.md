# Early NoM long handoff review

This packet selects the offline evidence for a fixed-recipient NoM swap.
Bob's timing check uses the current view's confirming momentum for the exact
short Unlock. A verified witness and a confirmation timestamp strictly before
`E_short` give the long leg a prospective confirmation window while the
short contract receive is still pending. The long confirmation bound must
be strictly before `E_long`. Entry state, account position and authority
have separate checks.
[Pinned delayed-receive regression](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/zenon/mock/ptlc_delayed_receive_test.go#L54-L123).

| Review item | Selected revision | Original local coverage |
| --- | --- | --- |
| Send-confirmed timing and receive rejection | `4c04cf8dbc08af8da2cb99f23c43bc31a40f8c0b` | 265 cases across 18 native harnesses |
| Exact short block and branch replacement | `f30273dd9761a4a2c14ef9cbb92fa8026a906efc` | 265 cases across 18 native harnesses |
| Retained sends and sender account progress | `9d0582992c8d7584f7d23771b550adad2976e7a9` | 11 selected native cases |
| Shared-clock comparison receipt | `7849834ca16d260c0b00a424136fd5ff0f4562eb` | 8 selected native cases |

The [subject manifest](qualification/nom-early-handoff-review-v1.json) pins
the engine and core trees, each original report and the locked workspace.
The two earlier suites used the core at `cc64ecf2efd0d92d82f921b52ffad8390be28052`.
The two selected suites used `8ba744e58b14179f23afad08fa34e7dc5bbd4025`.
Coverage is given per run because the selections overlap.

## Verify the retained evidence

Run the checker from the review package with local Git repositories
containing the subject's objects.

```sh
python3 -B qualification/verify_nom_early_handoff.py \
  --engine "$ENGINE_REPO" --core "$CORE_REPO"
```

The checker resolves the pinned objects independently of the checked-out
branches. It verifies each report's digest, source projection, lock digest,
platform and successful command records. Use `--object-root "$ORIGINAL_OBJECTS"`
to read original stdout and stderr by SHA-256 from retained storage.
Repeat the option when the objects span multiple stores. This checks the
original test membership and the dependency graph from the original Cargo
metadata. Raw streams may contain build paths and belong in private custody.

Use `--dependency-inputs "$PRIVATE_INPUTS"` when the dependency files are
available in the portable `registry/` and `vendor/` layout.
The checker verifies those files against the shared pinned inventory.
[Portable workspace and dependency layout](CROSS_CHAIN_RECOVERY_REVIEW.md#inspect-and-reproduce).

The [local check record](evidence/nom-early-handoff-review-check.json) binds
the checker and subject. It records the original stream comparison, all
120 registry files and 20 vendor archive digests, and seven refusal checks.

## Reproduce the terminal selection

Assemble the locked workspace on `aarch64-apple-darwin` with Rust 1.100.0.
Use the selected engine and core objects and the three Cargo files linked
in the subject manifest. Run the terminal selection from the workspace root.

```sh
export CARGO_INCREMENTAL=0
cargo test --offline --locked --release -p ptlc-swap-engine --jobs 2 --lib -- --exact \
  exchange::resolution::review::tests::delayed_short_receive_and_rollback_preserve_the_retained_long_original \
  exchange::resolution::review::tests::explicit_short_receive_rejection_is_distinct_from_a_pending_receive \
  exchange::resolution::review::tests::post_claim_confirmation_uses_checked_reference_time_and_a_strict_expiry
cargo test --offline --locked --release -p ptlc-swap-engine --jobs 2 --bin ptlc-review -- --exact \
  report::tests::handoff_checks_distinguish_short_refund_from_claim_and_long_funding \
  report::tests::report_keeps_a_late_short_receive_and_the_long_bound_distinct
cargo test --offline --locked --release -p ptlc-swap-engine --jobs 2 --test review_cli -- --exact \
  offline_disclosure_timing_is_bound_into_the_review_receipt \
  retained_long_review_binds_the_exact_tail_and_same_view_membership \
  same_source_capture_comparison_replays_each_checkpoint_without_advancing_custody
```

The expected counts are 3 library cases, 2 review binary cases and 3 CLI
cases with zero failures or ignored cases. An independent reproduction
should retain its own source and dependency pins, target, test identities,
exit status and complete streams.

## Questions for independent review

- Can the caller establish the current approved view, producer selection
  and exact short Unlock independently of the capture under review?
- Do the send-time cutoff and strict long bound stay sound when contract
  receive is pending, later rejected, or observed after the long expiry?
- Can a displaced send or a higher observed sender account position be
  mistaken for eligibility to hand off the retained long original?
- Does a future integration retain exact original bytes and durably record
  an unknown outcome before handing them off? Can it reconcile that
  outcome after a view change without replacing the original?

The branch-replacement and higher-account-position tests use modeled
momentums around retained synthetic account blocks. The receipt tests use
retained producer-pinned views. An original signed window exercising the
complete same-recipient flow is still an open evidence request.
Account-pool frontier, live execution, operator authority, canonicality,
finality and independent assessment remain open. Application and core
remain **NO-GO**.
[Independent review request](https://github.com/edgepillar/ptlc-research/issues/250).
