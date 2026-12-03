# PTLC Swap Engine

This Phase 1 prototype owns a local recovery journal for one fixed-recipient
NoM swap. It consumes an admitted, account-verified short original and uses
the Rust core to recover the public long completion. The caller authenticates
the agreement, selects the observed original and supplies a digest of its
admission receipt. Admission can precede contract receive execution. The
journal gives no authority to the receipt digest by itself.

## Recovery and handoff

1. Create a journal in an existing private directory on a local Unix
   filesystem. Retain the original agreement and this directory together.
2. `recover` verifies the short original and witness. It appends and syncs
   a charge containing the original bytes, both identifiers and the receipt
   digest before extraction. A durable charge without a completion stays
   `RecoveryOutcomeUnknown` after reopen and refuses another extraction.
3. The public long completion is synced before return. Reopening checks
   the retained completion against the long pre-signature. A repeated request
   for the same observation returns the retained completion.
4. `retain_long` verifies the independently selected long original and
   matches its witness to the retained completion. Once retained, selection
   is exact even for another encoding with the same NoM block hash.
5. `prepare_handoff` syncs `HandoffOutcomeUnknown` before returning owned
   bytes and both identifiers. A repeated explicit request returns the same
   original and leaves the outcome unknown.

Setup uses a separate `create` operation. Reopen requires a private regular
file and exclusive advisory ownership. It checks the agreement, record hash
chain and state transitions. Reopen syncs a valid journal before making its
state available. A torn tail refuses reopen and remains available for
diagnosis. The caller provisions and protects the directory against
deletion, rollback or replacement. The hash chain detects corruption and
provides no independent storage anchor. An I/O failure during append makes
the in-memory owner refuse further use until the journal is reopened.

## Offline tests

Use a sibling `ptlc-crypto-core` checkout at
`cb13a2642f7a5db19464e16e3670664c648d02d9` with the pinned dependency
sources available locally. Set `TMPDIR` to a
dedicated scratch directory. The tests use the core's two existing synthetic
account-block fixtures and write private regular files. Two tests kill a
child holding the journal lock immediately after a durable transition.

```sh
cargo test --offline --release
```

[Native recovery journal verification](evidence/nom-recovery-journal.json).

Application and core use remain **NO-GO**. Observation authentication, chain
inclusion, reorg reconciliation and settlement require separate evidence.

Licensed under either MIT or Apache-2.0 at your option.
