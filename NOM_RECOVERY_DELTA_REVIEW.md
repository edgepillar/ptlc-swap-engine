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
| Delayed recipient credit | [Recipient binding](evidence/nom-delayed-recipient-evidence-native.json), [prior receive placement](evidence/nom-prior-receive-placement-native.json), [modeled receive check](#modeled-recipient-receive-check) | Are the payout, signed receive, branch placement and actual recipient credit evaluated under their own evidence? Can a missing or replaced receive be reproduced from the selected views? |

The native cases use retained signed synthetic NoM views, modeled account
placement and local loopback HTTP. Same-recipient composition against original
momentum views, hardware power-loss behavior, live NoM execution, canonicality,
finality, hosted CI and independent assessment are open. Application and core
remain **NO-GO**. Report any findings against the selected source and identify
the exercised fixtures and excluded obligations.

## Modeled recipient receive check

The console's [pinned devnet fixture](https://github.com/sol-znn/ptlc-console/blob/3b6e5601da164c2c8a8274eac1a1a507924e9697/web/tests/fixtures/contract-chain.json)
contains 12 contract-payout and recipient-receive pairs. The offline readback
matched the payout links and verified 24 Ed25519 signatures across the linked
user sends and receives. Four direct `Unlock` calls link to a recorded
`Create` with a fixed recipient. Use the
[native receipt](evidence/nom-fixed-recipient-modeled-window-native.json) for
the immutable input digest, selected rows, engine and core trees, and original
stream digests. The fixture stays at its upstream location while its
redistribution terms are unconfirmed.

One targeted Rust test used the original account blocks and modeled momentum
windows with the fixture's RPC confirmation summaries. For each fixed-recipient
path, the engine reported the receive outside the view before inclusion,
inside the view after inclusion, and outside again in an alternative modeled
view. The fixture contains RPC confirmation summaries and the original momentum
windows remain outstanding. The native process exited zero. The cleanup
command failed before removal because it lacked the toolchain argument. The
original outputs and failed cleanup attempt remain retained.
[Momentum and fixture review request](https://github.com/edgepillar/ptlc-research/issues/250#issuecomment-7402040372).

Assemble a fresh private copy of the pinned offline workspace described above.
Set `PTLC_RECEIVE_TEST_OVERLAY` to the retained
[test overlay](qualification/nom_fixed_recipient_model_test.rs.txt) and
`PTLC_PUBLIC_ACCOUNT_FIXTURE` to the authorized original fixture. From the
workspace root, append the overlay once and run the named test.

```sh
(
  set -eu
  test "$(git hash-object ptlc-swap-engine/src/payout/tests.rs)" = \
    725f2785f61b93a0ae3a2f5b3078670d01b7631c
  cat "$PTLC_RECEIVE_TEST_OVERLAY" >> ptlc-swap-engine/src/payout/tests.rs
  CARGO_INCREMENTAL=0 PTLC_PUBLIC_ACCOUNT_CASES='[2,5,10,12]' \
    PTLC_PUBLIC_ACCOUNT_FIXTURE="$PTLC_PUBLIC_ACCOUNT_FIXTURE" \
    cargo test --offline --locked --release --package ptlc-swap-engine --lib \
      --jobs 2 payout::tests::public_devnet_fixed_recipient_receives_in_modeled_windows \
      -- --exact --nocapture
)
```

The expected native exit is zero with one passing test and the marker
`PTLC_FIXED_RECIPIENT_MODELED=4`. This test extends the review material with
modeled placement and leaves original-view qualification open.

## Original momentum windows

Run the [window request tool](qualification/nom_fixed_recipient_window_request.py)
against the authorized original account capture. The heights come from the
fixture's RPC confirmation and acknowledgment fields. The shortest request
is contract receive row 5, using a common anchor at height 30 and full views
through heights 34 and 35 on that devnet.

```sh
python3 -B qualification/nom_fixed_recipient_window_request.py "$PTLC_PUBLIC_ACCOUNT_FIXTURE"
```

For each view, retain the original RPC exchange for the frontier before the
bounded momentum read, the ordered momentums after the common anchor, and
the matching frontier after the read. Retain the full signed content of each
momentum. Select the source, anchor and expected producer keys from separate
evidence before replay with `view::verify_pinned_transcript`. Verify the
exact account headers for the unlock, contract receive and recipient receive
in the applicable view. The two views should share the prefix through the
first tip. A claim about removal requires a separate original view that
supports it. Keep raw exchanges and source evidence in private custody.

The [signed-window test overlay](qualification/nom_fixed_recipient_signed_window_test.rs.txt)
uses the existing producer-pinned verifier for the two views of row 5. Its
fixture check expects the same authorized `contract-chain.json` as the modeled
test. Put that file and the following inputs in a private directory:

- `selection.json` has schema `ptlc-receive-window-selection-v1`, the opaque
  32-byte hex `source_id`, an `anchor` with `height` and `hash`, the original
  `before_first_request_id` and `after_first_request_id`, and `producer_pins`.
  Each pin supplies `momentum` with `height` and `hash`, and `public_key_hex`.
  Select and retain the anchor and producer keys independently of the replies.
- `before-frontier-before.json`, `before-momentums.json` and
  `before-frontier-after.json` hold the original RPC reply bodies through
  height 34. The three corresponding `after-` files end at height 35.

Append only the signed-window overlay in a separate fresh copy of the pinned
offline workspace. Use the environment variable `PTLC_SIGNED_WINDOW_TEST_OVERLAY`
for its path and `PTLC_ORIGINAL_RECEIVE_EVIDENCE` for the private directory.

```sh
(
  set -eu
  test "$(git hash-object ptlc-swap-engine/src/payout/tests.rs)" = \
    725f2785f61b93a0ae3a2f5b3078670d01b7631c
  cat "$PTLC_SIGNED_WINDOW_TEST_OVERLAY" >> ptlc-swap-engine/src/payout/tests.rs
  CARGO_INCREMENTAL=0 PTLC_ORIGINAL_RECEIVE_EVIDENCE="$PTLC_ORIGINAL_RECEIVE_EVIDENCE" \
    cargo test --offline --locked --release --package ptlc-swap-engine --lib \
      --jobs 2 payout::tests::original_devnet_fixed_recipient_receive_in_pinned_windows \
      -- --ignored --exact --nocapture
)
```

The test requires the later signed view to extend the earlier one, the exact
unlock in both, and the authenticated recipient receive at the expected
momentum in the later view.

An offline ARM64 run passed the signed synthetic window test. The test checked
that both views used the same independent producer selection, then confirmed
that the later view was rejected without its producer pin. Invoking the
historical test with no original evidence directory returned the expected
missing-input error. The original devnet replay and independent assessment
remain outstanding.
[Native qualification receipt](evidence/nom-fixed-recipient-signed-window-loader-native.json)

### Historical placement from one signed page

An archived node may have all five signed successors even if it never retained
the original frontier replies. For row 5, a page of
`ledger.getMomentumsByHeight` with parameters `[31, 5]` supplies a separate
historical-placement input. Retain the original request and reply, together
with their source and custody record. The [upstream ledger method](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/rpc/api/ledger.go#L538-L579)
reports the query-time frontier in `count`; a historical reply can carry a
greater value than 35. The signed records include the producer key, signature,
and account headers. [Upstream wire fields](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/chain/nom/momentum.go#L56-L77)

Use `view::verify_pinned_archive` with chain 69, the independently selected
anchor at 30 and producer key pins, the original request ID, and the exact
expected end at 35. The reader checks every signature, link, height, and the
end hash. Use `membership_through` with the predecessor of the verified
momentum 35 to check placement through 34. Through both ends, the fixture's
unlock and contract receive should be included at 32 and 33 respectively.
The contract receive commits the payout as a descendant. If the signed
momentum page lists the child separately, it must match at the same height.
The exact recipient receive should first be included at 35. Report membership
within that verified archive interval. The original-transcript check
assesses what the selected source returned in each captured window.
Producer authority, canonicality, finality, and permission to redistribute
still require separate evidence. The original signed page is outstanding.

#### Check the archived placements without a test overlay

```sh
ptlc-review --nom-momentum-archive ARCHIVE_CONFIG.json
```

Use schema `ptlc-nom-momentum-archive-v1`. Select `chain_id`, `request_id`,
the historical `earlier` and `end` momentum IDs, and `history` with the
opaque `source_id`, independent `anchor`, and `producers`. Each momentum ID
has `height` and `hash`. Each producer has a `momentum` ID and a
`public_key`. Set `producer_selection` to the independently selected
digest of that key set and anchor. Supply file paths `request` and `reply`
for the original JSON-RPC bodies. Relative paths resolve from the current
directory. The `headers` array selects the account blocks to check. Each
header has `address`, `height`, and `hash`. Use lowercase hex for addresses,
hashes and public keys.

The command binds the request method, ID, start and count to the selected
interval, verifies the response and reports the exact byte digests. Each
header gets a separate placement at the earlier and final prefix. A
different block at the selected account position is reported separately.
For row 5, use the independently verified heights 34 and 35 as the two
prefixes and the authenticated account headers described below. Checking
placement leaves account-block authenticity, the payout link and the
provenance of the capture to their separate checks. The review command
performs offline reads and grants no action permission.

For an isolated devnet with seeded producers, `genesis_producers` accepts
the exact genesis `path` and independently selected `sha256`. The chain
identifier must match the archive. Each selected Ed25519 key must derive
an address listed in `PillarConfig.Pillars` as a block producer. The
reader still checks each momentum signature against its selected key.
The report counts the declared addresses, distinct selected producers
and momentum pins. Slot assignment, later producer enrollment and
consensus finality require separate evidence.
[Pinned RC3 address derivation](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/common/types/address.go#L208-L219).

The original stock RC3 archive at heights 301 through 305 verified five
momentum pins from two of the three genesis-declared producers. The
isolated candidate has the same address declarations under a different
chain identifier. The reader refused that candidate genesis for the
stock archive. A separate candidate capture verified momentum 2 against
the candidate genesis and corroborated it through two local roles.
[Native genesis producer verification](evidence/rc3-genesis-producer-archive.json).
[First signed candidate page](evidence/rc3-candidate-first-signed-page.json).

To review the first signed page after genesis without any account
observations, set `headers` to an empty array and use the height-1
genesis momentum ID for both `history.anchor` and `earlier`. Supply
`genesis_producers` and `exchange_sha256`. The latter contains `request`
and `reply` with the independently retained SHA-256 digests for the exact
JSON-RPC bodies. Supply the expected page end and producer selection
through the same fields as a membership review. The verifier reports
`signed_genesis_prefix` and an empty membership array when all checks pass.
The selected height-1 hash anchors the signed prefix. The pinned genesis
file supplies the chain identifier and eligible producer addresses.
Producer scheduling, canonicality and finality remain separate checks.
[Native qualification using the original stock RC3 prefix](evidence/rc3-native-genesis-prefix-review.json).

To corroborate the signed interval, add `corroborating_exchange` with a
distinct operator-selected `source_id` and `request_id`. Set its `request`
and `reply` paths and `exchange_sha256` digests to the separately retained
RPC exchange. The primary exchange also needs `exchange_sha256`. The
reader checks both originals against the same chain, anchor, end and
expected producer keys, then compares the verified momentum IDs in order.
A changing query-time frontier count is permitted if the returned page
covers the requested interval. The comparison reports
`matching_signed_prefix` and the common tip. Account exchanges, source
authentication, canonicality and finality require their own evidence.
[Two local stock roles checked against one signed interval](evidence/rc3-corroborated-genesis-prefix-review.json).

For `short_handoff`, the `create`, `create_receive`, and optional
`unlock_receive` inputs accept an original by-hash RPC exchange.
Each exchange uses the selected `block_hash` and `request` and `reply`
objects, each with its own `path` and `sha256`. Keep those files in the
approved evidence store. The reviewer checks the two retained messages,
the request and response IDs, and the exact returned account hash. It
passes the original result bytes to the existing handoff review. The
report records the two RPC digests and the selected block under
`account_rpc_exchanges`, and the exact result digest under
`capture_sha256`. Existing standalone account captures remain accepted.
The journal still supplies the selected short Unlock original. The
review's funding, inclusion and timing checks continue to apply.
[Native verification of original account exchange inputs](evidence/rc3-original-account-rpc-handoff.json).

To compare the short send before and after a contract receive, add an
independently selected `earlier_reference_time` to `short_handoff`. The
outer `earlier` and `end` select two signed momentums in the same
archive. Both assessments use the same freshness limit and long
confirmation budget. The earlier clock must be no later than the
ending clock. Each assessment uses only the membership in its own
prefix. The report includes the earlier assessment under
`earlier_prefix`. Where a receive is included, `short_receive` records
its hash, confirming momentum, timestamp and execution status.

When the earlier confirmation supports a long confirmation bound strictly
before its expiry and the same short send has a later verified receive,
the report includes `short_receive_after_early_window`. It binds the exact
send, the earlier tip, the long bound and the later receive on the same
checked archive. `receive_after_long_expiry` uses a strict comparison.
A method error retains the send confirmation and still selects the
separate rejection policy. The transition reports evidence with
`action_permission: "none"`.
[Native verification across the signed receive transition](evidence/nom-short-receive-after-early-window.json).

The modeled success case preserves the short send's original timestamp
when the receive appears after the long expiry. The earlier window is
assessed at its own clock. The ending window has expired. The modeled
method error remains a separate outcome.
[Native two-prefix timing qualification](evidence/rc3-two-prefix-handoff.json).

A native regression also uses a synthetic account-signed `ProxyUnlock`
and cryptographically verified momentum pages. The send is included one
second before the short expiry. The two separate signed suffixes include
the successful receive or method error four seconds after the long expiry.
Both preserve the same earlier recovery window. The successful receive
retains the original send confirmation, and the method error requires
the separate rejection policy. Historical review preserves the journal
checkpoint.
[Signed synthetic handoff boundaries](evidence/rc3-signed-handoff-boundaries.json).

For a longer historical interval, set `first_page_end` to the first
page's last momentum. Leave `end` as the overall selected end. Supply
`exchange_sha256` for the first page and list the remaining manifests
in `continuation_pages` as objects with `path` and `sha256`.
Each manifest uses schema `ptlc-nom-momentum-page-v1` and its own
`chain_id`, `history`, `end`, `request_id`, `request`, `reply`,
`exchange_sha256` and `producer_selection`. The history anchor must be
the previous page's exact end and the source and chain must agree
throughout. Each signed page keeps the 64-successor limit. The reader
accepts up to 16 pages and requires timestamps to increase across page
boundaries. When supplied, the genesis producer check applies to every
page. Each page can carry its own `corroborating_exchange`.

The report retains the custody digests under `pages`. Membership and
historical handoff timing use the complete verified interval. The signed
synthetic timing regression covers 103 successors in two pages of 64
and 39. It checks a short send one second before its expiry followed
101 momentums later by a successful receive or a method error. A separate
signed send at the exact short expiry is classified as expired.
[Native qualification across the long signed receive gap](evidence/rc3-long-signed-handoff-gap.json).
[Original five-page RC3 genesis archive qualification](evidence/rc3-linked-historical-archive-pages.json).

The locked Rust workspace at `75bfd1c10e2538618c01f4b4e67dcba8fb21cb75`
passed 293 tests across 20 harnesses on ARM64 macOS. The default suite
ignored one case that requires custody
of a pinned synthetic devnet capture. That case passed separately using
the same compiled engine test harness and the retained signed account
blocks with modeled momentum placement. Live PTLC recovery on the
isolated RC3 candidate remains unverified.
[Source pins and offline regression results](evidence/current-offline-native-workspace.json).

The optional `signed_account_send` object selects a user send for signature
and membership verification. Supply its `block_hash`, the independently
retained `reply_sha256`, and the paths `request` and `reply` for the exact
`ledger.getAccountBlockByHash` exchange. The command derives the account
header from the verified block and places it through both prefixes. An
included send requires its signed acknowledgment to belong to the archive
and precede the including momentum. The report links the request, reply
and exact account object by digest. The `headers` array can be empty when
this object is supplied.
[Native verification with an original local RC3 user send](evidence/rc3-local-signed-account-inclusion.json).

To check the paired contract receive, add `contract_receive` inside
`signed_account_send` with its own `block_hash`, `reply_sha256`, `request`
and `reply`. The receive must link to the signed send hash and its signed
destination. The reader recomputes the receive hash, including the ordered
descendant identifiers, and checks the exact receive header in the signed
archive. The reported `execution_context` must equal the momentum that
confirmed the send. The separate `included_at` momentum must be later.
Both timestamps come from the verified momentum records. The
`execution_status` reads the eight-byte result committed by the receive
hash, with either `success` or `method_error`. Unrecognized encodings
are refused. The status gives no detailed error reason and the command
leaves descendant payloads, contract state changes and settlement unverified.
[Pinned RC3 receive generation](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/vm.go#L408-L530).

The macOS ARM64 qualification passed three selected tests, including the
CLI replay of the signed synthetic archive. It exercised a historical reply
whose reported frontier was higher than the selected end and refused
changes to the request, reply ID, prefix or producer selection. The initial
staging attempt failed. A later attempt completed compilation and both test
commands before its report writer failed. The recorded qualification checks
the original command output and retains both failure states.
[Native archive command evidence](evidence/nom-momentum-archive-native.json).

Engine `33fec1c25704958728ec557c8646c6382da2be1d` passed the same three
tests with Rust 1.100.0 in the offline Linux ARM64 guest. The guest checked
150 pinned workspace files before the locked release build. The retained
record binds the selected engine and core revisions, boot inputs, and
original command streams. This run uses the signed synthetic fixture.
[Linux archive command evidence](evidence/nom-momentum-archive-native-linux-arm64.json).

Use the Linux report's evidence revision to inspect the selected source and
reported test membership from Git objects. The source-only check reports the
original Linux streams as `NOT_SUPPLIED`.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --momentum-archive \
  --core "$CORE_REPO" --source-only "$EVIDENCE_REVISION"
```

To check the original Linux run, supply the retained object directories for
the boot capsule and the guest output. The checker compares the tested
workspace, locked dependency graph, build harnesses and named results with
the original streams.

```sh
python3 -B qualification/verify_nom_follow_up_linux.py --momentum-archive \
  --core "$CORE_REPO" --object-root "$LINUX_ARCHIVE_OBJECTS" \
  --object-root "$LINUX_BASE_OBJECTS"
```

The earlier offline workspace passed 264 tests across 18 harnesses, including
both signed archive tests and the 262 previously qualified cases. The archive
tests used the existing signed synthetic momentum fixture. They include a
later query-time frontier, an incorrect prefix hash, incomplete or reordered
records, a missing producer pin, and an altered signature.
[Native archive qualification](evidence/nom-pinned-momentum-archive-native.json)

#### Verify a fixed-recipient credit from archived inputs

The archive config accepts a `point_lock_credit` object for a direct or
proxy Type-2 Unlock. Select `entry_id`, `unlock_hash`, `recipient`,
`funder`, `token`, `amount`, and the full compressed `point` in lowercase
hex. Supply `expires_at` as the Unix timestamp in the signed Create. The
`create`, `unlock`, `contract_receive`, and `recipient_receive` objects
each provide `path` and the independently selected `sha256` of the
account block JSON object from the RPC response. The `headers` array can be empty when
`point_lock_credit` is supplied.

The reader checks the signed Create terms, the exact Unlock and its
point witness, and the Unlock confirmation timestamp against the Create
expiry. The verified contract receive must reference that confirming
momentum. The asset and recipient must match the signed Create and the
recipient receive must consume the verified payout. The Unlock and
contract receive must be in both selected prefixes. The recipient
receive must be unobserved through `earlier` and included through `end`.
The report records each selected capture digest and reports Create
placement separately from funding execution.

The macOS ARM64 run checked the signed synthetic account blocks across
modeled momentum prefixes. That test covered the credit transition, the
expiry boundary, incorrect prefix and Unlock hashes, and a changed capture
digest. The signed synthetic momentum fixture separately exercised the
normal archive CLI. Three direct calls to the compiled command confirmed
ordinary archive reporting and refusal of missing or digest-mismatched
credit inputs. The matching original signed momentum archive remains
outstanding.
[Native credit tests](evidence/nom-type-two-archive-credit-native.json).
[CLI controls](evidence/nom-type-two-archive-credit-cli-controls.json).

#### Offline replay for contract receive row 5

Use a fresh private copy of the locked workspace with engine revision
`c42d80b16ec4fbd486b2e52ce86231713469bbd0`. Append the
[signed-window helpers](qualification/nom_fixed_recipient_signed_window_test.rs.txt)
and the [archive overlay](qualification/nom_fixed_recipient_archive_test.rs.txt)
in that order. Set `PTLC_SIGNED_WINDOW_TEST_OVERLAY` and
`PTLC_SIGNED_ARCHIVE_TEST_OVERLAY` to their paths. Place the following inputs
in the private directory named by `PTLC_ORIGINAL_RECIPIENT_ARCHIVE`.

- `contract-chain.json` is the exact pinned upstream account fixture.
- `archive-request.json` and `archive-reply.json` contain the retained JSON-RPC
  request and reply bodies. The request uses JSON-RPC 2.0, a positive numeric
  ID, method `ledger.getMomentumsByHeight`, and parameters `[31, 5]`.
- `archive-selection.json` contains schema
  `ptlc-recipient-archive-selection-v1`, a 32-byte opaque hex `source_id`,
  the independently selected `anchor` with `height` and `hash`, the
  `request_id`, and `producer_pins`. Each producer pin contains a
  `momentum` with `height` and `hash`, and the expected `public_key_hex`.

```sh
(
  set -eu
  test "$(git hash-object ptlc-swap-engine/src/payout/tests.rs)" = \
    725f2785f61b93a0ae3a2f5b3078670d01b7631c
  test "$(git hash-object ptlc-swap-engine/src/view.rs)" = \
    f99a32623e5b6f9b4b67cf2a872921451c777d1c
  cat "$PTLC_SIGNED_WINDOW_TEST_OVERLAY" "$PTLC_SIGNED_ARCHIVE_TEST_OVERLAY" \
    >> ptlc-swap-engine/src/payout/tests.rs
  CARGO_INCREMENTAL=0 PTLC_ORIGINAL_RECIPIENT_ARCHIVE="$PTLC_ORIGINAL_RECIPIENT_ARCHIVE" \
    cargo test --offline --locked --release --package ptlc-swap-engine --lib \
      --jobs 2 payout::tests::original_devnet_fixed_recipient_receive_in_signed_archive \
      -- --ignored --exact --nocapture
)
```

The account check authenticates the signed Create, the direct Unlock account
block and the recipient receive. It checks the committed payout against the
recipient and asset in the verified Create. The archive check binds the
request to its intended interval and the reply's signed records to the
selected producer keys. It tests exact inclusion through 34 and 35. The
scope leaves the PTLC witness, placement inside the anchor, and current-chain
authority to separate evidence.

The offline run verified the three account signatures and the payout's
recipient and asset against the exact account fixture. A separate synthetic
page exercised six request and producer controls. Invoking the original-archive
test without the evidence directory returned the expected missing-input
error. Original signed momentum placement remains outstanding.
[Archive replay qualification](evidence/nom-fixed-recipient-archive-case-native.json)

#### Separate point-lock check on the account fixture

The signed account records also supply the public type-2 witness in the
direct Unlock. With the exact same account fixture, a separate offline
check compared the point recovered from the disclosed scalar to the full
compressed point in the signed Create. The comparison matched and rejected
the opposite parity. The report contains no witness or point bytes.
[Point-lock qualification](evidence/nom-fixed-recipient-type-two-witness.json)

Use a source checkout at
[`ee386f47a766ccc11d8ea9c765adea3b34656635`](https://github.com/edgepillar/ptlc-research/commit/ee386f47a766ccc11d8ea9c765adea3b34656635)
for the public ABI codec and a Python environment with PyCA cryptography.
Use a privately held copy of the exact pinned account fixture.

```sh
PYTHONPATH="$PTLC_PUBLIC_RESEARCH" python3 -B \
  qualification/nom_fixed_recipient_type_two_witness.py "$PTLC_PUBLIC_ACCOUNT_FIXTURE"
```

The point check covers the supplied witness and Create pair only. The
original signed momentum page, contract execution, and independent
assessment remain open.
