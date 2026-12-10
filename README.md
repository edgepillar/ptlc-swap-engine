# PTLC Swap Engine

This Phase 1 prototype owns a local recovery journal for one fixed-recipient
NoM swap. It consumes an admitted, account-verified short original and uses
the Rust core to recover the public long completion. The caller authenticates
the agreement, selects the observed original and supplies a digest of its
admission receipt. Admission can precede contract receive execution. The
journal gives no authority to the receipt digest by itself.

## Isolated devnet results

- **v1a NoM to NoM.** The RC3 devnet confirmed both fixed-recipient payouts
  and the corresponding account credits. The early handoff used an
  authenticated short-send receipt which excluded the contract receive.
  In the observed chain the short receive completed before the long send.
  [Settlement evidence](evidence/rc3-v1a-live-settlement.json).
- **v1a receive boundaries.** An accepted short Unlock retained its
  send-confirming momentum when the contract received it after the long
  expiry. A separate expired send reached a method error and left the
  funded entry available. [Live receive evidence](evidence/rc3-v1a-live-receive-boundaries.json).
  [Native receive replay](evidence/rc3-v1a-native-account-receive-replay.json).
  A controlled RC3 fixture uses one adaptor transcript for both boundaries.
  [Adaptor receive evidence](evidence/rc3-v1a-adaptor-receive-boundaries.json).
- **v1b NoM to Bitcoin.** The RC3 devnet confirmed the NoM disclosure and
  QSR credit. The same disclosure produced the confirmed Bitcoin claim on
  regtest. A separate Bitcoin branch confirmed the refund after its locktime.
  [Settlement and refund evidence](evidence/bitcoin-v1b-local-settlement.json).
- **v1b paired refund.** A distinct funding output bound the NoM Create to
  a new Bitcoin pre-signature. Both creators received their refunds on the
  selected isolated chains. The native reader verified the pair using two
  signed NoM views and the retained Bitcoin regtest blocks.
  [Paired refund evidence](evidence/bitcoin-v1b-paired-refund-local.json).
  [Bitcoin refund recovery after a lost publication reply](evidence/bitcoin-v1b-refund-publication-interruption.json).
  [NoM refund credit across valid branch changes](evidence/rc3-v1b-nom-refund-branch-selection.json).
  [NoM refund recovery after signing and publication interruptions](evidence/rc3-v1b-nom-refund-publication-interruption.json).
  [Recorded paired refund after NoM rollback and restoration](evidence/rc3-v1b-recorded-paired-refund-restore.json).
  [Complete peer replay of the recorded NoM refund](evidence/rc3-v1b-recorded-paired-refund-peer-replay.json).

The current engine replayed the retained v1a credits, the standalone
v1b Bitcoin claim and both local views of the v1b paired refund. The v1a
relative-path package produced identical receipts after rematerialization.
[Current engine replay evidence](evidence/retained-settlement-current-engine.json).

The current reader also verified the combined v1b Bitcoin claim and NoM
recipient credit in both selected archive views.
[Current joint replay evidence](evidence/bitcoin-v1b-current-engine-joint-replay.json).

Application and core integration remain NO-GO. Independent review remains open.

## Fixed-recipient long handoff timing

Bob must have a path to release the retained long original before
`E_long` once a current authenticated view confirms the exact valid short
Unlock send at `send_timestamp < E_short` and its witness verifies.
`send_timestamp` is the timestamp of the confirming momentum. The long
entry, exact original and current authority must satisfy their own
handoff checks. The configured long-confirmation bound must be strictly
earlier than `E_long`.

The short contract receive may remain pending until after `E_long`.
The timing gate uses the verified send. A received rejection enters a
separate policy and a short send displaced from the selected view must
be evaluated again. Any future broadcaster must record an unknown
outcome durably before disclosing the original. Keep the exact original
and the disclosure record on rollback. The existing journal handoff
is a low-level custody primitive. The offline review exposes the
send-confirmed timing and exact short Unlock block hash under
`long_confirmation_after_verified_send`. The post-claim report records
settlement evidence.
[Offline regression evidence](evidence/nom-send-confirmed-early-handoff-native.json).
[Exact short send and branch replacement regression](evidence/nom-exact-short-handoff-native.json).
[Early handoff review and reproduction packet](NOM_EARLY_HANDOFF_REVIEW.md).
[Pinned RC3 delayed-receive regression](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/zenon/mock/ptlc_delayed_receive_test.go#L54-L128).
[Retained native RC3 result](evidence/rc3-retained-delayed-receive.json).

The [NoM recovery delta review](NOM_RECOVERY_DELTA_REVIEW.md) gives the selected
source, native evidence and reproduction procedure for the later observation
and recovery changes.

## NoM to Bitcoin funding output

The two-leaf Bitcoin profile commits to Alice and Bob's claim keys and
Alice's refund key under the published BIP341 NUMS internal point. The claim
leaf requires both signatures. The refund leaf requires Alice's signature
and the agreed absolute locktime through CHECKLOCKTIMEVERIFY. Refund heights
and Unix-time locktimes have distinct types and require separate timing
evidence when composed with NoM.
[BIP341](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0341.mediawiki).
[Pinned community contract construction](https://github.com/sol-znn/ptlc-console/blob/3b6e5601da164c2c8a8274eac1a1a507924e9697/sim/btc/btc.go#L32-L104).

```sh
cargo run --offline --release --bin ptlc-review -- --bitcoin-funding BITCOIN_CONFIG.json
```

Supply `schema` set to `ptlc-bitcoin-funding-review-v1`, the lowercase
32-byte hex keys `alice_xonly` and `bob_xonly`, `refund_locktime` as a
uint32, `amount_sat` as an integer and the canonical 43-byte serialized
Bitcoin TxOut as lowercase `output_hex`. The check matches the amount and
exact version 1 witness program. Its report includes the checked output
digest, leaf hashes, and locktime kind. Transaction inclusion, the selected
outpoint's unspent status and spend authorization require independent
evidence. The report grants no action permission.

The library also matches a claim or refund script and its 65-byte control
block to the agreed commitment. Execution and witness signature validation
remain separate requirements.

The native workspace suite passed 191 engine cases and 21 core cases on
`aarch64-apple-darwin` with engine `96cbe9b2bd6ae2309c2389a694746afc84cee470`
and core `cc64ecf2efd0d92d82f921b52ffad8390be28052`. It includes the BIP341
wallet vector, both locktime domains, exact output matching, and refusal
cases for changed amounts, scripts and control blocks. The first run found
an incorrect expected length in the BIP341 test. Its original result is
preserved alongside the completed rerun. [Native funding verification](evidence/bitcoin-v1b-funding-native.json).

### Selected Bitcoin outpoint and block proof

```sh
cargo run --offline --release --bin ptlc-review -- --bitcoin-funding-proof PROOF_CONFIG.json
```

Set `schema` to `ptlc-bitcoin-funding-proof-v1` and supply the two x-only
keys, `refund_locktime` and `amount_sat` described above. Supply the independently
selected lowercase `txid` in Bitcoin display order, its zero-based `vout`, and
`raw_transaction` as the path to a binary consensus-serialized transaction.
The transaction limit is 4,000,000 bytes. The review computes the txid and
matches the agreed script and amount at that output index.

For block membership, optionally supply an `inclusion` object with a lowercase
`block_hash` selected independently of the proof and `merkle_block` pointing to
the decoded binary bytes of a Bitcoin Core `gettxoutproof` result. The proof
limit is 1,000,000 bytes. Relative paths are interpreted from the current
working directory. The report binds the raw transaction, selected output and
proof by SHA-256. A successful proof matches the txid under the selected
header's transaction Merkle root and reports its index in that proof.
The txid excludes input witness bytes. Witness validity, proof of work,
chain canonicality, finality and unspent status remain unresolved. The
command performs offline file reads and grants no action permission.
[Bitcoin Core gettxoutproof](https://bitcoincore.org/en/doc/30.0.0/rpc/blockchain/gettxoutproof/).

The locked native suite passed 195 engine cases and 21 core cases on
`aarch64-apple-darwin`. It checked an independently assembled synthetic
transaction and partial tree, the SegWit txid boundary, exact output selection,
and refusal of a missing match or mismatched selected header.
[Native outpoint and block proof verification](evidence/bitcoin-funding-proof-native.json).

### Fixed Bitcoin claim template

The optional `claim_template` object supplies `raw_transaction` as a path
to the binary unsigned claim, `recipient_output_key` as the independently
selected 32-byte lowercase P2TR output key, and `fee_sat` as the agreed exact
fee. The template file limit is 4,096 bytes. The review uses the previous
output matched in the same funding review. It requires a version 2 transaction
with locktime zero and one input referencing that exact outpoint. The input
uses final sequence, an empty scriptSig and an empty witness. The only output
pays the selected P2TR script the funding amount minus the agreed fee. The
recipient amount must be positive and the payout must differ from the swap
funding script.
[Pinned community claim shape](https://github.com/sol-znn/ptlc-console/blob/3b6e5601da164c2c8a8274eac1a1a507924e9697/sim/btc/btc.go#L114-L144).

The report gives the claim txid, exact template SHA-256, payout and fee,
and the `SIGHASH_DEFAULT` digest for input zero under the checked claim
leaf. Its BIP342 context has no annex or executed code separator. The
signature digest commits to the previous output, sequence, payout and
claim leaf. Signature validity and relay policy remain `not_established`,
and `action_permission` is `none`.
[BIP341 signature message](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0341.mediawiki#common-signature-message).
[BIP342 tapscript extension](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0342.mediawiki#common-signature-message-extension).

The locked native suite passed 201 engine cases and 21 core cases on
`aarch64-apple-darwin`. It checked three independently assembled signature
digests and refusal of changed outpoints, witness data, recipient scripts
and fee amounts. [Native claim template verification](evidence/bitcoin-claim-template-native.json).

To check an existing public pre-signature, include `alice_pre_signature`
inside `claim_template`. Supply `expected_adaptor_point` as 33 bytes of
lowercase compressed SEC1 hex selected from the authenticated agreement
independently of the pre-signature. Supply `wire_hex` as the 65-byte
canonical v1 pre-signature in lowercase hex. The checker uses Alice's
BIP340 key from the verified claim leaf and the exact reviewed BIP342
digest. The expected adaptor point retains its compressed parity.

A successful `alice_pre_signature` result records the key, adaptor point
and SHA-256 of the public wire. Signature validity for the completed
Bitcoin witness and its NoM counterpart remains `not_established`. The
template's `action_permission` stays `none`.
[Pinned v1 public verifier](https://github.com/edgepillar/ptlc-research/blob/e6ee348c6520a2a0862e421347547dfeca346356/public_crypto/src/lib.rs).

The locked native suite passed 203 engine cases and 21 core cases on
`aarch64-apple-darwin`. It accepted both nonce parities and refused changed
claim terms, a negated adaptor point, and a fixture valid for Bob's key.
The fixtures were assembled with the public affine conformance oracle.
[Native pre-signature verification](evidence/bitcoin-claim-presignature-native.json).

For the NoM leg of this profile, `nom_point_lock` within
`alice_pre_signature` checks the exact retained NoM account-signed `Create`
against the same full compressed adaptor point. Supply `chain_id`,
`entry_id`, `funder`, `recipient`, `expires_at`, `token`, and `amount`
from the selected swap terms and NoM entry selection. Use lowercase
20-byte hex for each address, 10-byte hex for the token and 32-byte
big-endian hex for the amount. Supply `create_block` as the path to the
original RPC block object and `create_sha256` as its independently selected
32-byte SHA-256 in lowercase hex. The capture limit is 16,384 bytes.

The check requires the canonical type-2 `Create` arguments, including
the full 33-byte point and the nonzero fixed recipient. It recomputes the
NoM account block hash and verifies the funder's account signature.
The report records the signed send's selected entry ID and momentum
acknowledgement. Its `confirmation` and `receive_execution` remain
`not_established`. The Bitcoin template's `action_permission` stays `none`.
[Pinned community swap order](https://github.com/sol-znn/ptlc-console/blob/3b6e5601da164c2c8a8274eac1a1a507924e9697/sim/swap/swap.go#L444-L467).
[Pinned NoM point and destination checks](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L99-L140).

The locked native suite passed 205 engine cases and 21 core cases on
`aarch64-apple-darwin`. Public synthetic captures exercised both matched
point parities and refusal of a different point, recipient, amount,
capture digest or account signature.
[Native cross-chain point-lock verification](evidence/bitcoin-nom-point-lock-native.json).

An optional `observed_unlock` object inside `nom_point_lock` supplies
`block`, `block_hash` and `sha256` for a captured account-signed `Unlock`
or `ProxyUnlock`. The witness must match the complete compressed point
from the checked Create. The reviewer verifies the account signature,
canonical calldata, entry ID and fixed recipient. Its report carries
only public identifiers and the verification result. Confirmation,
contract execution and payout require their own evidence.
[Pinned NoM scalar and recipient rules](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L397-L426).

Set `observed_unlock.confirmation` to review the Unlock in the same pinned
view as the Create. Its optional `contract_receive` and `recipient_receive`
objects each contain `block` and `sha256`. A recipient receive requires the
contract receive. The review uses the Unlock send's confirming momentum
timestamp to check expiry. A successful payout must follow the checked
funding receive on the contract account and match the fixed recipient,
token and amount. The report distinguishes inclusion of the Unlock,
contract execution, the payout send and the optional recipient receive.

For the refund path, supply `observed_reclaim` inside `nom_point_lock`
with `block`, `block_hash` and `sha256` for the creator's account-signed
`Reclaim`. This option requires the same selected view as the Create.
Optional `contract_receive` and `funder_receive` each carry a `block` and
`sha256`; the funder receive requires the contract receive. The verifier
checks the original entry ID and creator, uses the Reclaim send's confirming
momentum for the expiry boundary, and checks the refund's account order,
destination, token and amount. It distinguishes a method error, a contract
refund and the funder's receipt. If the supplied Unlock and Reclaim both
claim checked payouts in the same view, the review refuses the conflicting
observations. The report grants no action permission.

For a selected-view confirmation review, add `confirmation` inside
`nom_point_lock`. Supply `view_history` as the path to a retained
producer-pinned history, `expected_head` as its independently selected
current checkpoint digest, and `producer_selection` as the digest of its
selected producer keys. The `history` object supplies `source_id`, the
`anchor` momentum identifier, and the `producers` list, using the same
pin format as the NoM resolution review. The history is reopened read-only
and the selected head's signed replies are checked again.

An optional `receive` object supplies `block` as the exact contract
receive RPC object and `sha256` as its independently selected digest.
The receive must reference the matched Create, commit to the momentum
that included it, and occur in a later momentum in the selected view.
The confirming timestamp must be strictly earlier than the entry expiry.
The report distinguishes a send outside the view, an included send awaiting
a selected receive, a receive outside the view, and successful execution in
the view. It records the source, checkpoint, and matched momentum IDs.
Canonicality requires separate evidence.
[Pinned NoM Create receive rules](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L311-L344).

The locked native suite passed 206 engine cases and 21 core cases on
`aarch64-apple-darwin`. The CLI exercised a successful receive, a later
view without the receive, stale checkpoint and producer-pin refusals, and
failures for a changed capture, execution status, confirming context, and
expiry equality. [Native selected-view confirmation](evidence/bitcoin-nom-confirmation-native.json).

Add `entry_patch_window` inside `confirmation` to check the type-2 entry
in the same selected view. Supply an ordered array of objects with
`height`, `hash`, `path`, and `sha256`. Include one exact raw momentum
patch per successor from the anchor to the selected tip, including empty
patches. The review verifies each archive SHA-256 and the SHA3-256
commitment in the producer-pinned signed momentum.

The `selected_view.entry_state.funding_write` report matches the final
operation on the selected entry key in the successful receive's
momentum. The expected bytes bind the creator, token, amount, expiry,
fixed recipient and full compressed point. The commitment applies to
the whole momentum. `at_tip` describes the last observed entry change
through the tip. A matching write in a different momentum does not
establish `funding_write`, and a later deletion preserves the earlier
write evidence. `reclaim_lock_at_tip` reports the companion key
separately. A key with no observed operation remains `unobserved`
because this mode has no anchor dump. The result carries no action
permission and leaves canonicality and finality unestablished.
[Pinned NoM PTLC storage layout](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/definition/ptlc.go).

The locked native suite passed 206 engine cases and 21 core cases on
`aarch64-apple-darwin`. The extended CLI case exercised an exact write,
deletion at a later tip, writes before and after the receive, opposite
point parity, and incomplete or mismatched patch windows.
[Native signed entry-state verification](evidence/bitcoin-nom-entry-state-native.json).

### Observed Bitcoin claim witness

Inside `claim_template`, add `observed_claim` with `raw_transaction` and
the independently selected `sha256` of the captured signed transaction.
The 4,096-byte limit applies to this capture. The review matches the exact
unsigned template and its committed claim leaf and control block. It
verifies both 64-byte Schnorr signatures under the template's default
script-path sighash, with Bob's signature first in the wire stack and
Alice's next. The optional verified `alice_pre_signature` supplies the
nonce for a separate `alice_pre_signature_nonce` comparison.
[BIP342 signature validation](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0342.mediawiki#signature-validation).

Set `observed_claim.verify_adaptor_completion` to `true` to require the
verified Alice pre-signature and check the completed signature against the
same full compressed adaptor point. This is a public signature check with
exact nonce binding. The report uses `verified_for_selected_point` for a
match and `different_nonce` for an otherwise valid claim with a different
nonce. Claim inclusion, the NoM receive outcome and action authority have
their own checks. Nine native claim tests and three offline CLI scenarios
passed with the public completion verifier.
[Native claim verification](evidence/bitcoin-public-completion-native.json).

Set `observed_claim.verify_completion_placement` along with
`verify_adaptor_completion` to check this completion against the complete
funding spend archive. The `adaptor_completion_placement` report requires
the exact transaction and witness identifiers to appear as the sole
matching outpoint spend after funding. It records the block, transaction
position, successor count and the agreed refund clock at inclusion when
available. Missing or conflicting evidence carries a separate status.
The result describes the selected archive and leaves canonicality, finality
and action authority to their separate checks.

To compare completion placement in two selected archives, set
`observed_claim.compare_completion_placement` on both inputs to
`--bitcoin-compare` or `--bitcoin-comparison-receipt`. Both observations must
use the same claim template, pre-signature and full adaptor point. The
comparison reports linked completion verification separately from position.
A shorter or different archive can lose a verified position while the
matching signature remains verified in the supplied inputs. Public
disclosure time, canonicality and finality remain unestablished.

To bind the witness to an independently selected header, add `inclusion`
inside `observed_claim`. Supply `block_hash` in display order, `raw_block`
as the full consensus-serialized block, and its independently selected
`sha256`. The review checks the transaction merkle root, exact signed
transaction at its index, and the coinbase's BIP141 witness commitment.
The block capture limit is 4,000,000 bytes. Without the block, the report
leaves `witness_inclusion` at `not_established`. The report records the
transaction identifiers and archive digests and leaves canonicality,
finality and relay policy unestablished. `action_permission` is `none`.
[BIP141 witness commitment](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0141.mediawiki#commitment-structure).

The locked native suite passed 208 engine cases and 21 core cases on
`aarch64-apple-darwin`. The observed claim cases checked signature order,
the leaf and control block, the last coinbase commitment output, and
distinct valid witnesses sharing a transaction ID.
[Native Bitcoin claim witness verification](evidence/bitcoin-claim-witness-native.json).

When the funding proof also supplies a `header_window`, the claim's
`selected_window` report compares both exact block hashes within that
window. It identifies a claim outside the selection, a claim before
funding, or a conflict in the recorded funding position. An ordered
claim follows funding in a later block or follows the funding
transaction in the same full block. For a same-block claim the
funding position in the full block must agree with the funding proof.
The report binds the window digest, heights and claim successor count
to the selected branch. Canonicality, finality and spendability require
their own evidence.

The locked native suite passed 208 engine cases and 21 core cases on
`aarch64-apple-darwin`. The CLI exercised five selected synthetic branch
layouts plus a claim outside the selected window.
[Native funding and claim order verification](evidence/bitcoin-claim-order-native.json).

### Observed Bitcoin refund witness

Add `observed_refund` to the top-level Bitcoin funding proof input.
Supply the independently selected `recipient_output_key`, `fee_sat`,
`raw_transaction` and `sha256`. The 4,096-byte signed capture must spend
the selected outpoint through the committed refund leaf. This profile
requires version 2, one input and output, an empty scriptSig, the agreed
`nLockTime` exactly and input sequence `0xfffffffe`. The three witness
elements are Alice's 64-byte default-sighash signature, the refund script
and its control block. The P2TR output and amount must match the selected
recipient and fee.
[BIP65 absolute locktime](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0065.mediawiki#summary).

The optional `observed_refund.inclusion` accepts the same exact raw block
pins as the claim proof. With a funding `header_window`, the report checks
the refund's position relative to funding and evaluates the lock at the
refund's own block. Height locks compare that block's height. Time locks
compare the previous median timestamp. Both comparisons require a value
strictly above the agreed locktime. With the default linked-header review,
a time lock requires 11 preceding headers. Missing clock history or a
refund outside the selected window leaves `locktime_at_inclusion` at
`not_established`. Signature validity, inclusion and lock satisfaction
are distinct fields. Canonicality,
finality and relay policy are unestablished. `action_permission` is `none`.
[BIP113 previous-block median time](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0113.mediawiki#specification).

The locked native suite passed 210 engine cases and 21 core cases on
`aarch64-apple-darwin`. Two signed synthetic refunds covered height and
time locks. Five selected inclusion windows exercised equality,
first eligibility, and incomplete previous-header history.
[Native refund witness and inclusion clock verification](evidence/bitcoin-refund-witness-native.json).

### Competing Bitcoin spend observations

Supply both `claim_template.observed_claim` and `observed_refund` to
include a `spend_resolution` report for their shared funding outpoint.
A witness-committed claim in the selected header window must follow
funding. A refund must follow funding and satisfy its lock at inclusion.
Changing the caller-selected window can change which of the two retained
captures is observed. Without a selected window the report leaves the
pair unresolved. With a selected window it binds the exact tip and
header archive digest.

If both witness-committed spends occur in the selected window,
`spend_resolution.status` is `conflicting_spends_in_selected_window`.
Both observations and their independent ordering and locktime results
remain visible. The report leaves canonicality and finality unestablished
and carries no action permission. Bitcoin Core separately validates
input availability against the UTXO view.
[Bitcoin Core input availability check](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/consensus/tx_verify.cpp#L163-L174).

The locked native suite passed 212 engine cases and 21 core cases on
`aarch64-apple-darwin`. Seven synthetic windows exercised a branch
change between the same two captures, unresolved observations, conflicting
funding order, a locked refund, and contradictory spend commitments.
[Native competing spend verification](evidence/bitcoin-competing-spends-native.json).

### Refund clock and conditional NoM claim window

With `inclusion` present, `header_window` accepts `anchor_height`,
`anchor_hash`, `tip_hash`, and `headers`. Supply the independently selected
anchor height and both hashes, and a file of concatenated 80-byte headers
ordered from anchor to tip. The default `linked` policy accepts 11 to
4,096 headers. The review checks every parent link and
requires the transaction proof's block to occur in that window. The report
records its height and successor count within the selected branch.

Set `header_window.validation` to `bitcoin_core_regtest` to qualify the
linked headers against the default Bitcoin Core regtest header rules.
Supply the exact regtest genesis at height zero and all headers through
the selected tip, capped at 4,096. This mode verifies the regtest compact
target `0x207fffff` and the proof of work of each header. Each successor's
timestamp must strictly exceed the median of its preceding 11 headers,
or the complete shorter history from genesis. The report includes the
verified header count, median-time check count and cumulative header
work from genesis. This verification leaves the future-time check,
block-body consensus, canonicality, and finality unestablished.
[Bitcoin Core regtest settings](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/kernel/chainparams.cpp#L530-L537).
[Bitcoin Core timestamp rule](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/validation.cpp#L4191-L4193).

The locked native suite passed 213 engine cases and 21 core cases on
`aarch64-apple-darwin`. The CLI accepted 3- and 13-header synthetic
windows from the exact regtest genesis and checked independent refusal
vectors for target, work and median-time errors.
[Native regtest header verification](evidence/bitcoin-regtest-headers-native.json).

### Observe a selected regtest funding archive over loopback

```sh
ptlc-review --bitcoin-regtest-observe OBSERVATION_CONFIG.json
ptlc-review --bitcoin-regtest-replay OBSERVATION_CONFIG.json
```

Use `ptlc-bitcoin-regtest-observation-v1` with the exact funding terms
and `raw_transaction` from the offline proof config. Supply independently
selected `tip` and `funding_block` objects with `height` and `hash`.
Select a numeric loopback `endpoint` with a port, a nonzero 32-byte
`operator_source` and an absolute path to a trusted `curl` executable.
Use a provisioned private `capture_directory`. The default mode accepts
an operator-controlled loopback RPC gateway.

For a locally controlled Bitcoin Core RPC listener, set the optional
`rpc_cookie` field to the absolute path of its private RPC cookie file.
The file must be a regular file with a single link and owner-only mode,
in an owner-only directory. Select the trusted listener before supplying
the cookie. The observer sends client authentication through curl's
stdin configuration and sends the same four read-only RPC methods.
Its report identifies the authentication mode and excludes the cookie
path and contents. Invalid cookies or failed requests stop the capture.
Cookie mode uses a distinct source identifier domain, with no credential
data included in the identifier.
[Bitcoin Core cookie format](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/rpc/request.cpp#L73-L112).
[curl configuration input](https://curl.se/docs/manpage.html#-K).

The observer reads the selected tip before and after the collection.
It walks the exact parent hashes to regtest genesis, verifies the selected
funding proof and checks every raw block from funding to the tip. It
retains the decoded Bitcoin bytes by SHA-256 after these checks. It syncs
the selection's `<selection_id>.bobs` manifest after syncing every
referenced object. The selection binds the source domain, funding and tip
positions, outpoint, and exact funding transaction and output. The
manifest binds the ordered content digests and archive digest. Its
`manifest_sha256` can be kept independently with the original selection.

If the observation command loses its output, reuse the original
configuration and funding file with `--bitcoin-regtest-replay`. This
checks the manifest and its objects with the same header, funding and
spend checks. Replay opens neither the RPC listener nor the cookie.
A missing manifest leaves capture completion unknown. An invalid or torn
manifest, a conflicting rewrite or a missing or changed object refuses
without repairing the evidence. The `proof_config` is ready for
`--bitcoin-funding-proof` or Bitcoin evidence history when run from
inside the capture directory. Source authentication, canonicality and
finality require separate evidence.
[Bitcoin Core chain view](https://bitcoincore.org/en/doc/30.0.0/rpc/blockchain/getblockchaininfo/).
[Raw header bytes](https://bitcoincore.org/en/doc/30.0.0/rpc/blockchain/getblockheader/), [raw block bytes](https://bitcoincore.org/en/doc/30.0.0/rpc/blockchain/getblock/).
[Funding proof](https://bitcoincore.org/en/doc/30.0.0/rpc/blockchain/gettxoutproof/).

For a direct handoff to funding, cross-chain or history review, supply
`retained_regtest` in the ordinary `ptlc-bitcoin-funding-proof-v1` input.
Use the original observation config as `observation_config` and supply
the independently retained `selection_id` and `manifest_sha256` from the
observation or a separate replay. The outer proof's terms and outpoint
must match the selected observation. Omit the outer `raw_transaction`,
`inclusion` and `header_window` fields with this option. Keep the original
observation config, its funding file and the private archive available.
The proof command reopens the selected archive offline, verifies the exact
manifest and every retained object, and uses the resulting funding and
header evidence with the caller's selected NoM and spend inputs.
Proof and comparison receipts bind the observation identifiers without
including local paths or claiming source authentication.

Add `header_window.block_archive` to enumerate references to the funding
outpoint in every full block from its funding height through the selected
tip, inclusive. Each ordered entry supplies `height`, `block_hash`,
`raw_block` and `sha256`. This mode accepts up to 64 blocks and 32 MiB
in total, with the existing 4,000,000-byte limit per block. It checks
complete coverage against the exact header window, each block's SHA-256,
transaction merkle root and witness commitment, and the exact captured
funding transaction at its proven index.

`funding_spend_scan` reports each matching input with its block, position,
txid and wtxid. It identifies a matching verified claim or refund capture
by both transaction identifiers and preserves other witnesses and
unclassified references. Multiple references or a reference before
funding are reported as conflicting evidence. The archive digest binds
the header digest, funding outpoint and ordered block pins. Zero references
means `no_spend_observed` over this archive. UTXO status, canonicality,
finality and action permission retain their independent criteria.
[BIP141 transaction and witness commitments](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0141.mediawiki#commitment-structure).

The locked native suite passed 214 engine cases and 21 core cases on
`aarch64-apple-darwin`. Five synthetic archives exercised zero references,
an exact refund, a different witness for its txid, competing references
and a reference before funding. The CLI refused incomplete coverage,
reordered blocks and altered witness or funding captures.
[Native full-block funding spend verification](evidence/bitcoin-funding-spend-archive-native.json).

With a complete archive, `spend_resolution` uses that archive even when
only one signed capture is supplied. An exact archived claim or refund
must match a verified capture by both txid and wtxid. For a refund, the
absolute lock is evaluated at the archive's inclusion block using the
selected headers. An independently selected spend proof can remain
outside the window while the same witness appears in the selected archive.
The resolution binds the archive digest and selected tip. It preserves
spends before funding, contradictory references and missing clock
evidence as unresolved outcomes with no action permission.

The locked native suite passed 214 engine cases and 21 core cases on
`aarch64-apple-darwin`. The extended CLI case covered eight complete
synthetic archives and retained an off-window refund proof alongside a
matching refund witness in the selected archive.
[Native archive spend resolution verification](evidence/bitcoin-archive-spend-resolution-native.json).

### Compare two selected Bitcoin views

```sh
cargo run --offline --release --bin ptlc-review -- --bitcoin-compare LEFT_PROOF.json RIGHT_PROOF.json
```

Both inputs use the Bitcoin funding proof configuration. The comparison
revalidates both inputs with their selected header windows and requires the
same funding outpoint, output and exact funding capture. It reports each
anchor, tip, funding position and header digest, plus the last common header
at a height represented in both windows. It distinguishes a shared tip,
an ancestor tip, a divergence, and the absence of a shared retained header.
When both views qualify from regtest genesis, it also compares observed
header work.

With complete funding block archives on both sides, the comparison retains
exact spend references, identifies a unique same-witness re-inclusion,
reports a changed witness for the same transaction and input, and lists
references present on only one side. Each pair preserves both block
positions. An ambiguous repeated reference stays separate on each side.
Changes describe the caller's selected views. Canonicality, finality and
action permission remain independent.

The locked native suite passed 215 engine cases and 21 core cases on
`aarch64-apple-darwin`. The comparison covered matching tips, extension
in either direction, divergence, spend removal, re-inclusion, changed
witness bytes, incomplete archive evidence and a mismatched funding capture.
[Native Bitcoin view comparison verification](evidence/bitcoin-view-comparison-native.json).

### Retain and verify Bitcoin evidence receipts

```sh
ptlc-review --bitcoin-receipt PROOF_CONFIG.json > PROOF_RECEIPT.json
ptlc-review --verify-bitcoin-receipt PROOF_CONFIG.json PROOF_RECEIPT.json
ptlc-review --bitcoin-comparison-receipt LEFT_PROOF.json RIGHT_PROOF.json > COMPARISON_RECEIPT.json
ptlc-review --verify-bitcoin-comparison-receipt LEFT_PROOF.json RIGHT_PROOF.json COMPARISON_RECEIPT.json
```

A proof receipt binds the complete verified Bitcoin funding proof report.
A comparison receipt binds the comparison report and the ordered digests
of both complete proof receipts. Each receipt type uses a separate SHA-256
domain and a 128 KiB limit. The verifier recomputes the selected evidence
from the supplied configurations and requires the exact original receipt
bytes, including the final newline. File paths are locators. Moving the
same retained inputs produces the same receipt.

Retain the independently selected inputs, their archives and original
receipt digest together. A successful replay establishes agreement with
that receipt. Chain canonicality, finality and action permission retain
their independent criteria.

The locked native suite passed 215 engine cases and 21 core cases on
`aarch64-apple-darwin`. The CLI reproduced both receipt types and refused
an altered supporting proof even when the comparison report stayed the same.
[Native Bitcoin receipt replay verification](evidence/bitcoin-evidence-receipts-native.json).

### Keep a Bitcoin evidence history

```sh
mkdir -m 700 BITCOIN_HISTORY
ptlc-review --bitcoin-history-init BITCOIN_HISTORY INITIAL_PROOF.json
ptlc-review --bitcoin-history-append BITCOIN_HISTORY APPEND_CONFIG.json
ptlc-review --bitcoin-history-inspect BITCOIN_HISTORY SELECTED_CHECKPOINT
```

The first proof must include a selected header window. An append config
uses `ptlc-bitcoin-history-append-v1` and supplies `expected_head`,
`previous_proof` and `next_proof`. The writer replays both proofs and their
comparison under an exclusive log lock. It checks the independently
selected head and requires the previous proof receipt to match that head
exactly. It syncs the next proof and comparison receipt before appending
their hash-bound checkpoint. The latest exact retry returns
`already_recorded` without appending a second record.

The history holds up to 64 transitions. Proof and comparison receipt
filenames use the SHA-256 of their exact file bytes, including the final
newline, with extensions `.bproof` and `.bcmp`. Inspection uses a shared
read-only lock, verifies the record chain and retained receipt bytes,
and checks the supplied checkpoint occurred in that chain. It reports the
selected checkpoint and current head, allowing a caller to recover a
complete transition after an interrupted return. An incomplete log record
requires separate recovery. Keep an independently retained checkpoint to
detect rollback. Underlying proof replay uses the receipt verifier with
the retained inputs. The history conveys no action permission.

The locked native suite passed 216 engine cases and 21 core cases on
`aarch64-apple-darwin`. The CLI reopened the completed transition, checked
the retained originals, suppressed a duplicate retry and refused stale,
rolled-back, altered or synthetically interrupted history. The incomplete
tail control used synthetic bytes in a test directory.
[Native Bitcoin evidence history verification](evidence/bitcoin-evidence-history-native.json).

A separate process termination test covers three points during append.
When the retained receipts precede the first log byte, the previous checkpoint
remains current and an exact retry records the transition. A partial log record
prevents complete inspection and reopening while preserving the recorded bytes. When
the complete record was synced before acknowledgement, reopening finds the new
checkpoint and an exact retry returns `already_recorded`. This test covers
process termination with synthetic receipts on the host filesystem. Hardware
power loss remains untested.

Compare a restored copy with another complete local history using a checkpoint
retained outside both copies.

```sh
ptlc-review --bitcoin-history-compare LEFT_DIR RIGHT_DIR REQUIRED_CHECKPOINT
```

Both copies must contain the required checkpoint in their common prefix. The
command validates the complete histories and their retained receipt bytes under
shared log locks. It reports the latest common checkpoint, both heads, and one
of `same`, `left_is_prefix`, `right_is_prefix` or `diverged`. A copy older than
the supplied checkpoint, an incomplete record, or a damaged receipt prevents
comparison. The report grants no action permission and selects no copy for
recovery. Underlying proof replay remains a separate check.

For a journal with a suspected partial final record, inspect the verified
prefix under a shared lock.

```sh
ptlc-review --bitcoin-history-inspect-tail PRIVATE_DIR REQUIRED_CHECKPOINT [EXPECTED_LOG_SHA256]
```

The report gives the last verified checkpoint, the verified byte count, and
the trailing byte count. `log_sha256` covers the entire log, including the
incomplete bytes. Supply an independently retained log digest to require an
exact file match. The required checkpoint must be in the verified prefix.
An invalid complete record, a damaged receipt, or an incomplete header
prevents a report. Diagnosis only reads the files. An incomplete log remains
ineligible for append and complete history comparison.

To recover an incomplete log into a new private directory, supply the
independently retained checkpoint that matches the last complete record and
the exact SHA-256 of the source log, including the incomplete bytes.

```sh
ptlc-review --bitcoin-history-recover-copy SOURCE_DIR NEW_DIR REQUIRED_HEAD EXPECTED_LOG_SHA256
```

The destination must be absent and outside the source directory. The command
checks every complete record and copies its exact bytes and the receipts it
references. It syncs the receipts before writing the recovered log, syncs the
directory and its parent, and checks the resulting copy before reporting its
head and digest. The source remains intact. During recovery a pending file
holds the staged bytes and the normal log path holds an empty reservation.
The checked file replaces that reservation with one local rename, so an
interruption at a record boundary leaves the shorter log in the pending file.
Keep an interrupted destination with its pending file and use a fresh
destination for a new attempt. If the process stopped after committing
the copy, inspect it against the required head to establish the result. The
copy qualifies only the retained history. Underlying proof replay,
canonicality and action authority require separate evidence.

To replay a complete journal from its original offline proof inputs, use
`ptlc-bitcoin-history-replay-v1` with `required_head` and an ordered `proofs`
array of proof config paths. Supply the initial proof followed by one proof
for each transition, including repeated proofs where the log records them.

```sh
ptlc-review --bitcoin-history-replay PRIVATE_DIR REPLAY_CONFIG.json
```

The command holds a shared history lock, requires the exact selected head,
and evaluates each proof once. It regenerates each proof receipt and each
adjacent comparison receipt, then checks them against the exact retained file
bytes. It works on complete recovered copies with the original inputs.
Replay leaves the history unchanged and grants no action permission.

To retain the replay result as a deterministic receipt, use
`--bitcoin-history-replay-receipt`. To verify it, supply the selected
history, replay config and exact saved receipt bytes.

```sh
ptlc-review --bitcoin-history-replay-receipt PRIVATE_DIR REPLAY_CONFIG.json
ptlc-review --verify-bitcoin-history-replay-receipt PRIVATE_DIR REPLAY_CONFIG.json RECEIPT.json
```

The receipt covers the complete journal SHA-256, the selected head and the
replayed report. Verification regenerates the receipt from the original
proof inputs and compares its exact bytes. A recovered copy with the same
complete journal and proof inputs yields the same receipt. Both commands
read the journal and leave its receipts unchanged.

For witness continuity, include `witness_binding` in the replay config.
Select `claim_template_sha256`, `alice_pre_signature_sha256` and the 33-byte
`adaptor_point` in lowercase hex. After checking the retained proof and
comparison receipts, replay summarizes the matching Bitcoin claim completion
and matching account-signed type-2 NoM Unlock captures. It records the first
verified input for each chain, any matching capture in the head input and
the number of matching replayed proofs. The first verified input remains
visible when later inputs omit the capture or its placement. The optional
summary leaves the log and proof receipts unchanged. Proof indexes describe
replay order. Public dissemination, disclosure time, canonicality and finality
require separate evidence.

For a refund with `nLockTime` equal to the agreed threshold and a nonfinal
input sequence, the next candidate block must have height strictly above a
height locktime. A time locktime must be strictly below the median timestamp
ending at the selected tip under BIP113. The complete history from regtest
genesis supplies the sample when it contains fewer than 11 headers. Equality leaves
the refund lock engaged. Once the lock passes, the claim and refund can
compete for the same output. The check covers the next-block absolute locktime.
[Bitcoin Core next-block check](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/validation.cpp#L148-L168).
[Bitcoin Core finality check](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/consensus/tx_verify.cpp#L17-L34).

With that window present, optional `timing` compares a NoM-first claim
schedule. All inputs are caller-selected positive integers in a common
analysis clock in seconds. Its assumptions are:

| Fields | Bound being supplied |
| --- | --- |
| `nom_disclosure_time` | Proposed NoM claim disclosure instant |
| `nom_earliest_expiry`, `nom_latest_expiry` | Earliest and latest instants the NoM momentum clock could reach the entry expiry |
| `bitcoin_earliest_refund` | Earliest possible Bitcoin refund instant under the admitted Bitcoin clock behavior |
| `nom_resolution_seconds` | Upper bound for NoM claim inclusion, observation, and bounded rollback and reinclusion |
| `bitcoin_resolution_seconds` | Upper bound for detection, recovery, Bitcoin claim inclusion and the chosen confirmation policy |
| `safety_margin_seconds` | Extra positive margin applied to each inequality |

The NoM disclosure plus its resolution budget and margin must precede the
earliest NoM expiry. The latest possible NoM expiry plus the Bitcoin budget
and margin must precede the earliest Bitcoin refund. This reserves time
for the Bitcoin claim even if disclosure happens near NoM expiry. A passing
result is `conditional_fit` and requires the selected next-block refund clock
to be below or at the agreed threshold. Callers supply the mapping from
NoM momentum time and Bitcoin height or median time into the analysis clock.
The report keeps `cross_chain_clock_binding` and `canonicality` at
`not_established` and `action_permission` at `none`.
[Frozen reference timing assumptions](https://github.com/edgepillar/ptlc-research/blob/e6ee348c6520a2a0862e421347547dfeca346356/docs/TRANSACTION_GRAPH.md#timing-assumptions-and-inequalities).

### Check funding conditions in both selected views

Set `cross_chain_funding` to an object with `minimum_bitcoin_successors`
and `minimum_nom_successors`. This option requires `timing`, an exact
Bitcoin Core regtest header window with its complete funding spend archive,
and the NoM point lock with selected-view confirmation and a signed entry
patch window. Each successor minimum counts blocks after the matched Bitcoin
funding block or NoM contract receive momentum, respectively.

The joint report checks that the Bitcoin funding archive has no observed
spend and that the NoM receive's exact entry write remains the last observed
write at the selected tip. It requires the signed NoM tip timestamp to be
strictly before the entry expiry and checks for a conflicting companion
reclaim value observed at the tip. The caller's conditional timing model
must also fit. The report binds both selected views to one receipt. It
leaves cross-chain clock binding, canonicality and finality unestablished
and grants no action permission.

`--bitcoin-compare` and comparison receipts also compare these conditions
when both inputs supply a joint funding review. The comparison requires an
exact match for the fixed NoM Create capture, Bitcoin claim template and
Alice's pre-signature. It shows which conditions hold in only one selected
view when the successor minima and caller clock assumptions are identical.
Changed policy, a missing joint review and different NoM checkpoint
selections are reported explicitly. To compare distinct NoM heads, point
each input at the retained view history for its independently selected head.
Set `compare_nom_branch` to `true` inside both `cross_chain_funding`
objects to compare the checked NoM momentum sequences. With the same
anchor, selected source and producer-key selection, the result identifies
the last common momentum and whether either selected tip is an ancestor
of the other or the sequences diverge. The comparison records different
sources, anchors or producer selections without assigning a branch relation.
This option leaves previous receipt formats valid when omitted. The result
describes the selected branches and leaves canonicality unestablished.

The locked native suite passed 198 engine cases and 21 core cases on
`aarch64-apple-darwin`. It checked the linked header fixture, both strict
locktime boundaries, the two timing margins, and the CLI's proof requirements.
The evidence retains the initial test compilation failure and its successful
rerun. [Native refund-context verification](evidence/bitcoin-refund-context-native.json).

### Check the selected NoM and Bitcoin outcomes together

Set `cross_chain_settlement` with `minimum_bitcoin_successors` and
`minimum_nom_successors` to check both sides of the same point-lock profile.
Supply a complete regtest Bitcoin spend archive with adaptor completion
placement enabled, plus the NoM Unlock confirmation in the pinned Create
view. The shared claim template, pre-signature and full compressed point
bind the two observations.

The Bitcoin depth starts at the exact archived claim. The NoM depth starts
at the verified recipient receive of the checked payout. An included
contract payout send can still be awaiting that receive. A missing or
expired observation prevents the combined success status even when the
minimum is zero. The report remains scoped to the selected inputs.
Cross-chain clock binding, canonicality, finality and action authority
require separate evidence.

For a NoM window spanning multiple pages, supply
`claim_template.alice_pre_signature.nom_point_lock.archived_confirmation`
in place of `confirmation`. Its `path` and `sha256` pin the
`ptlc-nom-momentum-archive-v1` selection with empty `headers`, pinned
exchanges and the pinned producer genesis. Its `receive` pins the exact
Create contract receive with `block` and `sha256`. Put the Unlock contract
receive and recipient receive under `observed_unlock.confirmation`.
Select an archive that includes the Create acknowledgment and continues
through the recipient receive and the requested successors.

The proof receipt binds the NoM archive manifest SHA-256, selected
anchor and tip alongside the Bitcoin spend archive and shared point.
Archived settlement comparisons require the same archive manifest before
comparing NoM receive placements or the paired conditions.

When both proofs request settlement review, `--bitcoin-compare` compares
the selected Bitcoin claim and NoM recipient receive. It requires the same
Create capture, claim template, pre-signature and full point. It distinguishes
the same transaction or receive in a different position from a placement
verified only in one input. It compares the combined conditions only when the
successor minima, NoM anchor, source and producer selection match. Comparison
receipts and history replay retain that result with the proof bindings. The
comparison establishes no canonical branch, event chronology or known reorg.

### Check both selected refund outcomes

Set `cross_chain_refund` with `minimum_bitcoin_successors` and
`minimum_nom_successors` to review refund evidence for the same point-lock
profile. Supply the complete regtest funding-spend archive and pinned
NoM Create confirmation. Supply `observed_refund` and `observed_reclaim`
when their original captures are available.

For a NoM window spanning multiple pages, replace `confirmation` with the
same `archived_confirmation` selection described for settlement. Include
the Create acknowledgement and contract receive, then select a window
through the funder receive and the required successors. Supply
`observed_reclaim.contract_receive` and `observed_reclaim.funder_receive`.
The paired refund report and proof receipt bind the selected archive
manifest SHA-256 and tip.

The Bitcoin refund qualifies only when the verified witness matches the
sole ordered spend in the selected archive and its lock was satisfied at
inclusion. The NoM refund qualifies only with the verified funder receive
in the selected view. The successor thresholds count from those exact
placements. A missing placement cannot satisfy a zero threshold. The report
distinguishes each side's evidence from its depth result and records whether
the combined conditions hold on both, one or neither side. A proof receipt
retains the result. Cross-chain clock binding, canonicality and finality
remain unestablished, and the report authorizes no action.

### Identify the observed outcome across both views

Set `cross_chain_outcome` with the same successor minima, complete regtest
archive and pinned NoM Create confirmation. For a signed NoM archive, use
`archived_confirmation` as described for settlement and refund. The outcome
report binds the selected manifest SHA-256 and tip. Supply the available Bitcoin
and NoM observations. A Bitcoin claim counts only with verified adaptor
completion placement for the selected pre-signature and full point. A
Bitcoin refund requires the exact locked-path witness and a satisfied lock
at inclusion. The NoM outcome requires the verified recipient receive for
Unlock or the verified funder receive for Reclaim.

The report identifies two claims, two refunds, either direction of a mixed
claim and refund, or missing placements. `paired_depth_met` separately checks
the two successor minima. A visible Bitcoin spend without the matching
adaptor completion may remain unresolved for the selected swap. Each
pattern describes the selected evidence without selecting a canonical
history, declaring finality or granting recovery authority.

Set `compare_outcomes` to `true` in both `cross_chain_outcome` objects to
include the outcome comparison in `--bitcoin-compare`. The same Create,
claim template, pre-signature and full point must bind both proofs. The
comparison distinguishes verified outcomes, exact positions, reinclusions
and placements present in only one view. It compares each depth result
when the corresponding minimum matches. A changed NoM anchor, source or
producer selection prevents NoM placement and depth comparisons in histories.
Archived outcomes require an identical NoM anchor, source and manifest
digest for those comparisons. A history and an archive support a Bitcoin
comparison only. The joint depth comparison requires both minima and the
NoM selection to match.
Comparison receipts and evidence history replay bind the explicit opt-in to
both proof receipts. Chain removal requires separate evidence.

The [archived outcome replay](evidence/bitcoin-v1b-archived-outcomes.json)
records both claims and both refunds for the two retained v1b swaps. It
also records the comparison receipts and the missing-credit controls.

## Recovery and handoff

The [cross-chain recovery review packet](CROSS_CHAIN_RECOVERY_REVIEW.md)
identifies the frozen source, exact native evidence and reproduction inputs
for independent assessment.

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

`prepare_selected_handoff` also requires the exact reviewed journal tail,
the retained long original's SHA-256 and NoM block hash, and a nonzero review
receipt digest. The first request syncs a handoff frame containing the
receipt digest. Its predecessor is the reviewed checkpoint. The retained
long original is fixed by the preceding journal frames.

After reopening, repeating the entire selection returns the same bytes
at the same journal tail. The journal continues to report
`HandoffOutcomeUnknown`. The caller verifies the receipt and applies
the handoff policy. `ReviewJournal::selected_handoff` exposes the recorded
selection for read-only reconciliation. When a retained long original is
reviewed through the CLI, `selected_handoff` carries the reviewed
checkpoint and receipt digest in the report and its receipt.

Existing handoff frames retain their unbound format. The selected handoff
uses event tag `6` followed by the 32-byte receipt digest. Readers that
predate this format refuse journals containing the new event.
[Selected handoff verification on macOS ARM64](evidence/nom-selected-handoff-native.json).
[Selected handoff verification on Linux ARM64](evidence/nom-selected-handoff-native-linux-arm64.json).

## Observed RPC sends

`recover_from_rpc` accepts one exact block JSON object from an admitted
observation, a separately selected SHA-256 capture digest and the expected
NoM block hash. It verifies the signed account fields and the short entry's
BIP340 witness before recording the charge. Both RPC and protobuf recovery
require zero attached amount. The same check applies when retaining a long
original and replaying journal records. RPC confirmation and paired block
fields carry no authority in this path. The charge retains the exact JSON
object, its two identifiers and the observer's receipt digest. Replay
rechecks the capture before accepting the retained state. Original protobuf
charges use their existing event format.
[Native verification of zero-amount recovery admission](evidence/nom-verified-unlock-amount-native.json).

The pinned node's address pool query is keyed by the sender account.
`getAccountBlockByHash` reads committed blocks. The unreceived mailbox lists
committed sends and can omit a send once a receive is present in the account
store. These paths expose structured account objects. The source adapter
must retain the selected object bytes and authenticate the observation and
its receipt. A missed object or a failed publish response establishes no
conclusion about disclosure. [Pinned ledger API](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/rpc/api/ledger.go#L123-L185).
[Pinned mailbox scan](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/rpc/api/ledger.go#L343-L371).

The RPC capture can supply the short witness before a receive is known.
The long handoff still requires a separately selected signed protobuf
original. A recovered completion or retained RPC object does not satisfy
that handoff requirement.

## Read-only attempt scan

`scan::scan_attempts` checks up to eight selected block hashes, up to four
16-block pages in the selected sender's unconfirmed pool, and up to 64
blocks from a selected sender account height. It tries these paths in that
order until it finds a valid short witness. Pool pagination follows the
reported `count`. The pinned node returns `more` as false for both of
these list methods.
[Ledger read methods](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/rpc/api/ledger.go#L123-L236).

The `ObservationSource` implementation authenticates the selected source,
correlates the request at the transport boundary, and caps the incoming
reply at 512 KiB. The scanner checks the JSON-RPC response ID, query-specific
hash or sender, and account height range. It validates those bindings for
every row in a returned list and verifies the first matching account
signature and witness. It requires the source adapter to retain the exact
matched request and reply before charging the journal. The receipt digest
binds the source ID, request, reply, selected object and node block hash.
Offline receipt replay applies the same checks to the retained list.

An account-history reply must contain the consecutive heights starting
at the requested height, through the reported frontier or the 64-block
limit. The reported frontier is the account height in that reply. A
frontier below the requested height yields an empty window.
[Pinned account range reader](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/account/account_block.go#L37-L63).

A pool page can shift between reads. An empty result or bounded scan reports
only the observed replies. A proxy sender beyond the selected sender's
window can be found when its block hash is supplied. Observations from
rejected requests and other senders require additional sources. Once the
journal records a charge, scans return the durable status without issuing
more requests. `retained_completion` can read a durable public completion
after reopen.

### Local HTTP and retained exchanges

`local_http::LoopbackHttpSource` connects to a caller-selected numeric
loopback endpoint using an explicitly selected trusted curl executable. It
allows the three attempt-scan methods and the two momentum reads described
below. It checks the HTTP response code and streaming byte limit, with
connection and transfer deadlines. The
operator controls the local listener and configures its source identity.
A loopback address supplies a routing boundary. Independent authentication
of the listening process and its chain view remains an operator concern.
[Pinned node HTTP defaults](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/node/defaults.go#L30-L47).

`archive::ExchangeArchive` retains an exact request and reply in one private
file named by the receipt digest. It checks the selected object inside the
reply, syncs the file and directory, and verifies the retained bytes before
the scanner can charge recovery. Reopen checks their digests and response
binding. A partial file stays in place and refuses replacement. An exact
repeat reuses the existing file. `short_receipt_digest` reconnects the
journal to its archived exchange after a reopen.

## Source view and branch changes

`view::observe` reads `ledger.getFrontierMomentum`, one bounded
`ledger.getMomentumsByHeight` window starting immediately after the selected
anchor, and the frontier again. It requires the same checked frontier on
both reads and rejects incomplete windows. The bound is 64 momentums and
512 KiB per reply. The caller selects the source, chain and trusted anchor.
[Pinned momentum RPC methods](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/rpc/api/ledger.go#L463-L537).

The verifier recomputes each SHA3-256 momentum identifier and checks the
advertised Ed25519 signature, predecessor link, height and timestamp order.
Version 2 commits both dynamic plasma prices. Membership requires the exact
account address, account height and block hash in signed momentum content.
[Pinned momentum hash](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/nom/momentum.go#L81-L115).

`verify_transcript` rechecks the returned exact replies. Comparing checked
windows from one source and anchor distinguishes the same view, extension,
shorter prefix and fork. `reconcile_send` reports membership of a retained
short or long send in each window. A fork leaves recovery and handoff
records intact. Eligibility of momentum producers, canonicality, receive
execution and payout require independent evidence.

### Retained source views

`view_history::ViewHistory` stores the exact frontier and window replies in a
private content-addressed snapshot. It syncs and checks the snapshot before
appending the checkpoint that selects it. A committed checkpoint is synced
and read back before it becomes the current in-memory head. The history
covers one source, chain and anchor and holds at most 128 checkpoints. Submitting the same
snapshot at the head returns its existing checkpoint.

Reopen validates checkpoint links and rechecks each selected snapshot's
momentum hashes, signatures and ancestry. A supplied independently retained
checkpoint must be present in the restored history. A later complete entry
can be reopened after an interrupted return. A coherent older restore is
detectable only if the independent checkpoint is newer. A torn checkpoint
or replaced snapshot leaves the damaged bytes in place and refuses reopen.

Each accepted checkpoint reports the view's relation to the previous one.
An observed shorter prefix advances the history with its own checkpoint.
The earlier snapshot remains available by digest. Returning a new view
leaves the separate recovery and handoff journal intact.

### Independently selected producer keys

`view::ProducerPins` binds an independently supplied set of momentum IDs and
expected Ed25519 public keys to one source, chain and anchor. The pinned read
and transcript verifiers check the key after verifying the momentum hash and
signature. Both frontier replies and every momentum in the window must match
the selection. A view exposes the selected pin-set digest. The ordinary
structural view verifier continues to support historical captures.
[Pinned consensus producer check](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/verifier/momentum.go#L439-L488).

`ViewHistory::create_pinned` commits the pin-set digest in a separate history
header. Append, reopen and replay use the same producer selection. The caller
keeps the pins and any independent checkpoint outside that history. Tests use
previously signed synthetic momentums. Live producer election, trusted pin
provisioning and finality remain separate requirements.

## Selected payout evidence

`payout::observed_payout` starts from the journal's retained zero-amount
unlock send and a checked view. The view must include the momentum the
unlock acknowledges, before the one that confirmed it. The check verifies the linked contract receive at
the momentum that confirmed that send. It recomputes the parent and child
account hashes, checks the status bytes and verifies the single payout's
sender, fixed recipient, token, amount and account linkage. The parent's
descendant commitment covers the payout. A separately listed child must
appear in the same momentum as the parent.
[Pinned child confirmation rule](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/momentum/ledger_store.go#L76-L100).

The agreement digest for this check is SHA-256 of
`Zenon/PTLC/NoM/payout-agreement/v1` followed by a NUL byte, the 32-byte
context digest, and the short then long asset fields. Each asset contains
the 10-byte token identifier followed by the 32-byte big-endian amount.
The prepared terms already commit the destination of each leg. The caller
retains the opening with the negotiated agreement.

A supplied recipient receive must reference the exact payout and carry the
recipient's valid account signature. Its acknowledgment must belong to the
same checked view at or after the payout's inclusion, and its own inclusion
must follow that acknowledgment. The API distinguishes payout, recipient
receipt, method error and unavailable view evidence. Results leave recovery
and handoff records intact and do not establish spendability or finality.

## Funding observation

`funding::observed_funding` checks the ordinary fixed-recipient BIP340
`Create` path for one role. The caller opens the agreed asset amounts and
tokens with `payout::Opening`. Its context digest commits the outer agreement
root, short and long funder addresses and expiration times in that order,
and the selected minimum expiration gap. Times and the gap are in seconds
and encoded as 8-byte big-endian integers. The caller chooses the gap as
part of its protocol policy.

The signed user send must hash to the selected entry identifier and carry
the agreed funder, asset, recipient, point lock and expiration. Its momentum
acknowledgment must occur before the exact send header in the selected view.
An accepted observation also requires an exact successful contract receive
in a later momentum. The receive must name the send and acknowledge the
momentum that included it, with a confirmation timestamp strictly before
expiration. The verifier distinguishes missing send membership, missing
receive evidence and receive membership outside the view. A non-success
status is outside the acceptance profile. Refunds require separate evidence.
[Pinned Create execution](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L256-L317).
[Pinned confirmation context](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/supervisor.go#L235-L284).
[Pinned embedded receive and refund](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/vm.go#L408-L530).

Funding observation is read-only. It leaves recovery pre-signature checks
to recovery admission. It establishes neither the current entry state nor
the authority or finality of the supplied view. The tests reuse two
retained synthetic signed sends and one source receive fixture. Tests of
their view membership use a synthetic hash-bound window. A fully signed
funding and recovery transcript remains open.

## Combined exchange observation

`exchange::observed_exchange` evaluates both legs against one agreement,
recovery journal and momentum view. The result records the selected tip
and the observations for the supplied legs. An absent funding receive
leaves the corresponding leg waiting for funding acceptance. The next
step uses the unlock original already retained by the journal.

For a successful payout, the Create receive must be present by the momentum
that confirmed the unlock. The unlock confirmation timestamp must be strictly
before expiration. The payout must follow the Create receive on the contract
account. An immediate account successor must name the exact Create receive
as its predecessor. Intervening account blocks are outside this check.
An observed unlock method error remains an error outcome even after expiry.
Competing headers at one account position cannot supply payout membership.
[Pinned unlock execution context](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L401-L441).

The combined regression retains both signed Create sends, the exact signed
unlock originals and the matching public pre-signatures from the bilateral
account fixture. It uses a modeled momentum sequence and recomputes unsigned
contract blocks at the selected positions. Recipient receives have separate
signature tests. A combined signed momentum and recipient-receive transcript
remains open. The observation never changes recovery or handoff status.
[Bilateral account fixture](https://github.com/edgepillar/ptlc-research/blob/9761234907e259f0dbb73e4606c37970bb9bcf5a/compatibility/fixtures/nom_bilateral_graph_v1.json).

### Reconcile from retained views

`exchange::reconcile_exchange` takes a recorded baseline checkpoint and
compares the same evidence against the retained head of that history. It
checks the recorded log and verifies the exact signed momentum replies at
both checkpoints. A snapshot retained before an interrupted append cannot
serve as a checkpoint. The comparison derives the relation between the two
selected views, including when intermediate checkpoints were skipped. The
caller supplies the same retained Create and receive captures to both checks.

For each supplied leg, `Transition::leg_changes` identifies retained,
gained, lost and moved confirmations along the linked path. If an old
receive drops out after the send moves, its execution context cannot qualify
a receive on the new branch. A receive still present with a mismatched
execution context causes a verification error. Lost linked evidence records
a change in the selected view. Previously retained witness and handoff
records remain available. Source selection, rollback resistance against an
independently retained checkpoint and canonicality remain caller concerns.

The signed view replay tests use retained source replies without matching
exchange blocks. The exchange fork and shortening tests use retained signed
account blocks with modeled momentum positions.

### Retain the exact account captures

`exchange::CaptureArchive::retain_at` selects an existing checked checkpoint
and verifies the supplied evidence against that view. It retains the exact RPC
account objects, including their JSON encoding. The archive keeps one private
file per SHA-256 body digest. A small manifest binds at most eight body digests
to the selected agreement and recorded baseline. Each bounded object is
synced before the manifest is synced and its digest is returned.

Keep the returned manifest digest with the agreement and the independent view
checkpoint. After a restart, `CaptureArchive::reconcile` checks the manifest,
loads the exact objects and recomputes the linked observations using the
reopened journal and view history. An exact retry reuses the same files.
Missing, changed or partial files refuse replay and stay in place for review.
Captured account objects carry no independent transport or source attestation.

For captures collected over RPC, `account_rpc::fetch` makes one bounded
`ledger.getAccountBlockByHash` request. It checks the response ID, recomputes
the ordered descendant hashes and checks the selected account block hash.
It retains the exact request and response before returning the receipt. A
null result supplies no capture. Account authorization and execution checks
remain with the funding and payout observers.
[Pinned ledger lookup](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/rpc/api/ledger.go#L123-L185).

`CaptureArchive::retain_rpc_at` stores receipt references from the same
caller-selected source ID as the view history. `CaptureArchive::reconcile_rpc`
reloads and verifies the matching exchanges and extracts the original objects
without copying them into separate object files. The source ID is a local
selection. The operator remains responsible for authenticating the endpoint.

## Reclaim and refund observation

`reclaim::observed_reclaim` checks the ordinary creator-only reclaim for one
accepted fixed-recipient `Create`. It binds the exact zero-amount
`Reclaim(hash)` send and its account signature to the selected funder and
entry. A successful refund requires an acknowledged contract receive and
its exact asset transfer to that funder in the checked view. The confirming
momentum of the reclaim send must be at or after expiration. The optional
funder receive has its own account signature and inclusion checks.
[Pinned Reclaim execution](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L318-L400).

Missing receive evidence, an observed method error and a verified refund
produce distinct results. The verifier checks the predecessor for a direct
contract account successor. The regression uses retained unsigned source VM
blocks for refund execution and rejects the unsigned send at the public
authorization boundary. A combined account-signed reclaim and funder-receive
fixture remains open.

### Observe claim and reclaim together

`exchange::resolution::observe` evaluates the supplied unlock and reclaim
attempts against one checked view and the same accepted Create for each leg.
It reports an unresolved entry, a verified claim payout or a verified refund
payout. Account credit has a separate signed receive and inclusion check.
Two successful paths for one entry return a conflict with both confirmations.
Both source methods remove the consumed entry on success.
[Pinned entry consumption](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L345-L438).

`exchange::resolution::reconcile` repeats the same evidence at two recorded
checkpoints. A payout that leaves the view can return the leg to unresolved
without altering the retained recovery records. The combined tests use signed
claim originals and a modeled view for the account paths, signed momentum
captures for checkpoint replay and typed observations for the conflict rule.

`CaptureArchive::retain_resolution_at` saves references to the exact retained
RPC exchanges for both paths. The manifest binds the agreement, recorded
checkpoint and the selected unlock candidate for each supplied leg. The short
selection also binds its recorded admission receipt. The manifest stores
references only. Existing account captures and RPC archives keep their format.

After restart, `CaptureArchive::reconcile_resolution` checks the saved manifest,
reloads the exact RPC objects from the view history's source ID and verifies
both paths at the baseline and head. A changed unlock selection on a supplied
leg requires a new manifest. Recording a candidate for an omitted leg leaves
existing evidence usable. The custody regression uses signed momentum captures
with pending funding and an unsigned reclaim object. Reclaim authorization and
inclusion remain separate checks.

### Review the current head and observed depth

`CaptureArchive::review_resolution` checks the exact independently supplied
history head and producer pin-set digest before assessing the current
resolution. A valid older history prefix fails when the supplied checkpoint
selects a later head. The review binds the signed frontier timestamp to the
caller-supplied Unix reference time. It refuses a future timestamp or an age
beyond the supplied bound. An age equal to the bound is accepted.

Payout and account credit get separate depth results. Depth counts the
verified successor momentums after the inclusion momentum. The caller supplies
the minimum, including zero when appropriate. This read-only review leaves
handoff decisions to their own admission policy. The external checkpoint,
reference clock, canonicality and finality require independent evidence.

### Offline review command

Run the command against an existing journal, pinned view history and resolution
archive.

```sh
cargo run --offline --release --bin ptlc-review -- REVIEW_CONFIG.json
```

The configuration is a JSON object of at most 32 KiB. Hex strings use lowercase
without a prefix. Relative directory strings resolve from the command's working
directory.

| Field | Contents |
| --- | --- |
| `schema` | `ptlc-nom-resolution-review-v1` |
| `directories` | Paths `journal`, `view_history`, `captures` and `rpc` |
| `capture_manifest` | 32-byte retained resolution manifest digest |
| `history` | 32-byte `source_id`, `anchor` with `height` and `hash`, and `producers` array of `momentum` and `public_key` objects. Each `momentum` has `height` and `hash`. Hashes and keys are 32 bytes. |
| `agreement` | Integer `chain_id`, 33-byte `adaptor`, 32-byte `context_root`, integer `minimum_gap_seconds` and `short` and `long` leg objects |
| Each leg | 32-byte `entry_id`, 20-byte `recipient`, 32-byte `entry_key`, native 65-byte `pre_signature`, 20-byte `funder`, integer `expires_at`, 10-byte `token` and 32-byte big-endian `amount` |
| `policy` | 32-byte `expected_head` and `producer_selection` digests and integer `reference_time`, `maximum_age_seconds` and `minimum_successors` |

The report on stdout names the baseline and head, their relation, the verified
tip timestamp and each supplied leg's funding, resolution, payout depth and
credit depth. Failed reviews return a fixed error code on stderr and a nonzero
exit status. The command opens the retained files through read-only descriptors
and shared advisory locks. Concurrent reviews can share the locks. An active
writer with an exclusive lock causes the review to fail. The executable
regression uses private directories with mode `0500` and retained files with
mode `0400`.

`RecoveryJournal::open_for_review`, `ViewHistory::open_pinned_for_review` and
`CaptureArchive::review_read_only` provide the same review path for library
callers. They verify the stored bytes under the selected terms and checkpoint.
Write durability and handoff approval remain the responsibility of the
exclusive owner.

#### Check a proposed disclosure time budget

Set the optional `policy.disclosure_budget` object to assess a prospective
two-leg path from the selected `reference_time`. Supply three positive
integer durations in seconds.

| Budget field | Path covered by the assumed bound |
| --- | --- |
| `short_confirmation_seconds` | Short preparation and send through its confirming momentum |
| `short_execution_observation_seconds` | Short confirmation through observing its successful contract receive |
| `long_confirmation_seconds` | That observation through long preparation, send and confirmation |

The short confirmation bound is the reference time plus the first duration.
The long confirmation bound adds the other two durations in sequence. Each
leg's `fits` field requires its bound to be strictly earlier than that leg's
agreed expiration. This evaluates delayed short execution even when short
confirmation fits. The check runs after the pinned archive and freshness
review. It refuses an unbound opening, zero duration or arithmetic overflow.

The optional `disclosure_timing` report contains the three assumptions, the
two confirmation bounds and expirations, and `action_permission: "none"`.
Receipts bind this report to the selected agreement, view, and reference time.
The policy relies on separately justified delay bounds and clock assumptions.

Set `policy.send_confirmed_disclosure_budget` to estimate the early path.
Supply `short_confirmation_seconds` for short preparation through
verification of the short send's confirming momentum, and
`long_confirmation_seconds` for long preparation through long confirmation.
Both must be positive. The short confirmation bound starts at the checked
reference time. The long bound adds the long budget to that short bound.
Both bounds must fall strictly before their respective expirations.

Both budget objects may be supplied together. The receipt binds the early
bounds and assumptions under `send_confirmed_disclosure_timing`, with
`action_permission: "none"`. This is a prospective estimate. At handoff,
verify the actual short send and its witness and check the live timing,
entry, and authority requirements. A known receive rejection follows its
separate policy.
[Native timing and receipt verification](evidence/nom-send-confirmed-disclosure-timing.json).

#### Check the long confirmation window and short settlement

Set `policy.long_confirmation_after_short_seconds` to a positive integer
bound for long preparation, submission and confirmation. The review checks
the selected head and reference time before assessing the short send and
settlement.

`long_confirmation_after_verified_send` records the exact short Unlock block
hash, its confirming momentum and timestamp, and the projected long
confirmation bound. A pending contract receive leaves this timing result
available. If the selected view displaces the short send, the timing report
sets `observed_short_send` to null. The strict long expiry and receive
rejection remain distinct checks.

Set `policy.include_short_send_confirmation` alongside
`policy.long_confirmation_after_short_seconds` to bind the short Unlock's
block hash, confirming momentum, timestamp and expiry to the receipt even
when the send is confirmed at or after expiry. A re-included send uses the
selected branch's confirming momentum. The field is null when the review
cannot use a short confirmation for this timing check. An explicit receive
rejection remains a separate outcome.
[Native confirmation and branch replacement verification](evidence/nom-short-confirmation-reinclusion-native.json).

Set `policy.minimum_short_send_successors` to a nonnegative integer to bind
the confirming momentum's successor count in the selected view. The
`short_confirmation_depth` report records the selected threshold and
whether the exact confirmation reaches it. An unobserved confirmation
stays unobserved at threshold zero. With `include_handoff_candidate`, an
unobserved confirmation or insufficient depth leaves the candidate
incomplete. Omitting the field leaves the original candidate checks in
effect. This setting is independent of the payout depth policy and the
strict time budget before `E_long`.
[Native short send depth verification](evidence/nom-short-send-depth-native.json).

Set `policy.retained_short_rejection` to the independently retained manifest
digest of an earlier capture that verified a rejection. This option requires
`policy.long_confirmation_after_short_seconds`. The review checks the source
in the same view log before the selected head and replays it under the journal
checkpoint stored in that manifest. If the current view still includes the
exact rejecting receive after the same confirming momentum for the same
Unlock, the early timing and retained-long handoff checks report the rejection.
The `retained_short_rejection` report and receipt bind the source checkpoint,
snapshot, journal checkpoint and placement, including a rollback that removes
the rejection from the selected view. A native macOS ARM64 selection passed
12 cases, covering modeled rejection placement and rollback, receipt binding,
and CLI refusal of an unusable rejection source.
[Native head review verification](evidence/nom-retained-rejection-head-review-native.json).

With a verified short claim in the current view, the report binds the exact
short contract receive hash, its inclusion momentum and that momentum's
timestamp. The receipt also records whether that receive preceded the long
expiry. The projected long confirmation bound is the checked reference time
plus the supplied budget. The late receive is settlement evidence. The
send-confirmed timing check uses the earlier confirming momentum.

The `long_confirmation_after_short` receipt field retains the supplied budget
and uses `observed_short_claim: null` when the selected view provides no
verified short claim. It carries `action_permission: "none"`. Payout and
recipient credit depth remain separate parts of the review.

The combined regression replays retained signed account blocks with modeled
momentums. It checks a timely short send whose successful receive appears at
the long expiry, then disappears in a shorter view. The send-confirmed
report still identifies the short block in that shorter view. A fork with a
different block at the same account position removes the send evidence while
the exact long original and unknown handoff phase stay retained. Producer
and live-chain acceptance require their own evidence.

#### Bind a retained long original to the review

Set `policy.retained_long_original` to an object with the independently
selected `journal_checkpoint`, `original_sha256` and `block_hash`. All
three values are 32-byte lowercase hex digests. This selection also requires
`policy.long_confirmation_after_short_seconds`.

The review checks the exact journal tail and both original identifiers within
the shared read locks. It reports the retained journal phase and membership of
the exact long send at the same baseline and head used for the payout review.
The receipt binds these results with the short-claim proof and long timing
assessment from that review. Absence from the selected view
and a different block at the same account position are separate outcomes.

When the journal advances, the prior exact checkpoint refuses selection even
if it remains a valid `required_journal_checkpoint` prefix. A selection at the
new tail can report `handoff_outcome_unknown`. This review emits only the
identifiers and evidence status, with `action_permission: "none"`.

Set `include_account_context` within that policy object to also report the
signed predecessor's exact hash and account height, its membership at both
checkpoints, and presence of the signed momentum acknowledgment in each
window. The predecessor belongs to the Unlock sender's account. In the
bilateral fixture it is the short Create. The predecessor is null for a valid
first account block. A different block at the predecessor position reports
its own hash. This context covers
the selected windows. Current account frontier and execution eligibility
require separate evidence.

Set `include_handoff_checks` in the same object to group the current evidence
for long handoff review. The receipt includes the account context and one
status and reason for each of the journal phase, short payout depth, long
funding, send-confirmed time budget, predecessor, acknowledgment and long
send.

A confirmed refund is a conflict. The short payout depth is settlement
information. A projected long confirmation at the long expiry is a timing
conflict. A retained unknown handoff and a long send outside the selected
window both stay unknown.
These checks describe the supplied evidence with `action_permission: "none"`.
Current entry state and authority remain separate requirements.

Set `include_handoff_sender_check` to also bind the long sender's position to
the handoff checks. It includes the standard checks and adds
`handoff_checks.sender_position` to the receipt. An exact retained send, a
different block at that position or a higher observed block for the sender
reports a conflict. The higher block establishes progress in the selected
window and leaves the retained send's placement unknown. If the sender is
only observed below the retained height or is absent from the window, the
account position check stays unknown. Current account-pool frontier and
execution eligibility require separate evidence.
[Native sender-position verification](evidence/nom-handoff-sender-check-native.json).

Set `include_handoff_candidate` in the same object to include the sender
check and bind `handoff_checks.selected_view_candidate` to the review
receipt. The report also includes the exact short send confirmation when
available. The candidate requires a retained long original, timely verified
short send, accepted long Create, and the long acknowledgment and any required
predecessor in the selected view. An observed conflict at or above the retained
account position blocks the candidate. Missing short payout evidence remains a
settlement detail, so a pending short receive leaves this path available.

`checks_passed_in_selected_view` covers the supplied momentum view. The
candidate also checks current entry state, the Create write, the reclaim
lock and the deadline when an `entry_patch_window` is supplied. Unresolved
entry checks keep that candidate incomplete. A signed entry conflict blocks
it. The entry state remains unestablished when the window is absent. Anchor
snapshot facts remain conditional. The current account-pool frontier and
action authority require their own evidence. The candidate report carries
`action_permission: "none"`. A known receive rejection reports
`short_receive_rejection_requires_separate_policy`.
A recorded handoff with an unknown outcome stays in reconciliation even when
the selected view has changed.
[Native candidate verification](evidence/nom-handoff-candidate-native.json).
[Native signed entry candidate verification](evidence/nom-handoff-entry-native.json).

Set `include_handoff_outcome` on `policy.retained_long_original` to bind
the observed outcome to the recorded handoff. It requires a selected
handoff record and its exact long original. For each of the baseline and
head windows, the report identifies the send's membership, the linked
contract receive status and the evidence of recipient credit. A payout
in the view can coexist with an unobserved credit or a signed recipient
receive outside that view. A method error has no payout evidence.
The receipt binds both windows to the recorded selection and original.
The journal phase stays `handoff_outcome_unknown`. Account-pool frontier
and finality stay unestablished, with `action_permission: "none"`.
[Native handoff outcome evidence](evidence/nom-handoff-outcome-native.json).

Set `include_account_progress` in the same object to include the exact
retained short send's membership and the highest observed account height
for the long sender at both checkpoints. The long report distinguishes
an exact match, a different block at that position, and a sender observed
above the retained height while the retained position is outside the window.
The last result records the higher block and its including momentum.
It leaves the retained send's inclusion and the account-pool frontier
unresolved. The report carries `action_permission: "none"`.
[Native account progress verification](evidence/nom-handoff-account-progress-native.json).

Set `include_entry_handoff_checks` in the same object with an
`entry_patch_window` to add the entry evidence to the handoff review. This
option includes the standard handoff checks. At the exact reviewed head it
reports the entry's current storage state, the match between the entry write
and a verified Create receive, and the companion reclaim-lock state. In the
plain Create profile a signed reclaim-lock write is a conflict. A snapshot
fact supplies conditional context while its authority remains unverified.
The Create link compares the exact agreed entry bytes at the verified receive
momentum. It retains that historical result when later patches change the
current state. The account block hash omits `ChangesHash`, so the link
requires the signed momentum patch at the receive checkpoint.
The deadline check uses the selected tip time, review reference time and
configured long confirmation budget, with the bound strictly before expiry.
Funding acceptance, source authority, execution and finality retain their
own evidence requirements. The result carries `action_permission: "none"`.
[Pinned Create receive storage behavior](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L285-L315).
[Pinned account hash fields](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/nom/account_block.go#L241-L280).
[Pinned Unlock expiry comparison](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L413-L424).

Set `policy.retained_long_original.reclaim_lock_profile` to
`"rc3_plain_create"` when the selected chain is independently qualified
to use the pinned RC3 rules. Supply a complete signed patch window and
enable the entry handoff checks or the handoff candidate. A verified plain
Create receive must include the exact entry write, and that write must
remain current in the selected view. Under these conditions RC3 establishes
the initial absence of a companion key, and replay must observe no writes
to that key to use the inference. The receipt identifies the source
revision and verified receive while retaining the raw unobserved status.
A signed write remains a conflict, a signed deletion proves absence,
and an anchor snapshot remains conditional. With no profile selected, a
key with no observed operation remains unknown.
[RC3 plain Create](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L313-L345).
[RC3 CreateWithReclaimLock](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L650-L688).

For a retained RC3 `embedded.ptlc.getById` exchange, set
`policy.retained_long_original.frontier_entry_capture` with the input paths
`request` and `reply` and their `request_sha256` and `reply_sha256` pins.
The verifier caps each file at 4096 bytes. It binds the request to the
selected long entry and checks the reply's RPC identifier, creator, token,
amount, expiry, point type, point lock, and fixed destination. A null result
is unobserved. RPC errors and malformed or mismatched records refuse review.
The receipt carries the byte digests and a terms-match result. RC3 reads the
account-pool frontier, so the receipt records `chain_binding: "not_established"`
and keeps the long funding evidence check separate.
[Pinned RPC method](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/rpc/api/embedded/ptlc.go#L39-L57).
[Pinned JSON entry fields](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/definition/ptlc.go#L148-L191).

The separate Rust API [`view::patch::replay_key`](src/view/patch.rs) checks
archived `Patch.Dump()` bytes against the signed `ChangesHash` of every
momentum after the selected anchor through the tip. It requires a
producer-pinned view and the complete ordered patch sequence. The last put
or delete for the exact physical key determines the result. An untouched key
remains unobserved because the API has no baseline value at the anchor.
The preserved signed fixture covers a generic ledger write and delete across
a two-momentum window. A PTLC entry requires a source-pinned storage key,
decoded terms and a matching signed patch or independently qualified anchor.
Producer eligibility, source authority, canonicality and finality remain
independent requirements.

For a retained long original, set `policy.retained_long_original.entry_patch_window`
to an ordered array of patch descriptors. Each descriptor supplies the
momentum `height` and `hash`, the `path` of the raw patch bytes and their
`sha256` digest. Supply one file per momentum after the anchor through the
selected tip, including an empty file for an authenticated empty patch.
The verifier caps each file at 512 KiB and checks the order and commitments
against the reviewed head. It derives the RC3 `PtlcInfo` key from the long
entry ID and compares the last write with the exact ABI encoding of the
selected agreement. A delete reports its momentum. A window without a write
or delete for the selected key reports `unobserved`.

The read-only receipt records the checked tip, number of patches, any
matching change and a `window_sha256` binding. That digest covers the ASCII
domain `Zenon/PTLC/NoM/entry-patch-window/v1` followed by a zero byte, the
big-endian uint64 patch count, and each big-endian uint64 height, 32-byte
momentum hash and 32-byte file SHA-256 in order. Current execution requires
independent evidence. The receipt records `action_permission: "none"`.
[Pinned PTLC storage schema](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/definition/ptlc.go#L51-L59).

When an independently selected full momentum database dump is available, set
`policy.retained_long_original.entry_patch_snapshot` with its `path` and
`selection_digest`. Use the raw `DumpDB().Dump()` bytes from the selected
anchor, bounded to 512 KiB. The selection digest is SHA-256 over the ASCII
domain `Zenon/PTLC/NoM/entry-snapshot/v1`, a zero byte, the 32-byte source ID,
the big-endian uint64 chain ID and anchor height, the 32-byte anchor hash,
and the 32-byte SHA-256 of the raw dump.

Use the digest from a separately qualified snapshot export. The verifier
requires ordered, unique put records and matching frontier metadata, then
checks the long entry at the anchor and replays the entire patch window.
Use an empty patch array when a producer-pinned anchor is also the tip.
The receipt records the snapshot digest and distinguishes
`anchor_matched_terms` and `anchor_absent` when the long key has no subsequent
operation. The dump's authority and completeness still require independent
qualification. A missing key in the supplied dump alone conveys uncertainty
about the chain state.
[Pinned database dump format](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/common/db/patch.go#L214-L234).
[Pinned frontier bookkeeping](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/common/db/store.go#L29-L45).

Set `policy.retained_long_original.include_reclaim_lock` to `true` with an
entry patch window to include the companion `PtlcReclaimLock` record. A
stored lock adds a signature requirement to reclaim after expiry. The receipt
reports the last signed write or delete, or the state carried forward from the
supplied anchor, with the applicable momentum and source. A canonical stored
record reports `present` and its Ed25519 or BIP-340 point type. A conflicting
encoding reports `noncanonical_value`. An untouched key with no snapshot
reports `unobserved`. Reclaim eligibility still depends on the participant,
entry, deadline, execution context and any required authorization.
[Pinned reclaim-lock storage](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/definition/ptlc.go#L255-L305).
[Pinned reclaim expiry and signature checks](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L662-L705).

#### Review the funding sequence

Set `policy.include_funding_sequence` to `true` to compare the momentum
acknowledged by the verified short Create signature with the successful long
Create receive in each selected view. The report returns separate results for
the recorded baseline and current head.

| Status | Selected view evidence |
| --- | --- |
| `unobserved` | The supplied evidence lacks the verified short Create or an in-view successful long Create receive. |
| `acknowledgment_outside_view` | The short signature and long receive verify. The exact acknowledged momentum is missing from the selected window. |
| `earlier_acknowledgment` | The short Create acknowledges a momentum earlier than the long receive's inclusion. A later signing time is still possible. |
| `acknowledgment_covers_long_receive` | The short Create acknowledges the exact long receive's momentum or a verified successor. |

The result binds an observation context. It has `action_permission: "none"`.
The [staged funding protocol](https://github.com/edgepillar/ptlc-research/blob/e6ee348c6520a2a0862e421347547dfeca346356/docs/NOM_REFERENCE_CLIENT_PROTOCOL.md#required-party-sequence)
also requires a current entry check and long pre-signature verification before
short funding. The signer's actual sequence of actions needs separate evidence.

#### Review recipient credit evidence

Set `policy.include_credit_evidence` to `true` to show the receive evidence
for each leg at the baseline and current head. Each result follows the
selected claim or reclaim payout. The same option works with paired captures.

| Status | Selected view evidence |
| --- | --- |
| `null` | The selected leg has no verified payout. |
| `receive_not_supplied` | The payout is verified and no recipient receive was supplied. |
| `signed_receive_outside_view` | The linked recipient receive verifies, and the selected view lacks the exact block. The report includes the block hash. |
| `receive_in_view` | The report identifies the verified recipient receive by block hash and inclusion momentum. |

The receipt binds the requested evidence and records `action_permission: "none"`.
Omitting the option preserves the existing receipt format.

### Reproduce a saved review

The receipt mode binds the resolution manifest digest, agreement digest, chain
identifier and full review report. The report includes the selected head,
producer selection, reference time and depth policy. Local paths stay in the
input configuration. A receipt uses schema `ptlc-nom-resolution-receipt-v1`.
Its digest is SHA-256 of the ASCII domain `Zenon/PTLC/NoM/review-receipt/v1`, a
zero byte and the compact JSON serialization of `payload`.

When `required_journal_checkpoint` is supplied, the report includes
`journal_checkpoints.required` and `journal_checkpoints.reviewed`. The
receipt binds both the requested checkpoint and the exact journal tail
under the shared review lock. An advanced journal can pass the prefix
check and produce a new receipt. Replaying the saved receipt requires the
original reviewed tail. Reports without a configured checkpoint retain
their existing representation.

```sh
cargo run --offline --release --bin ptlc-review -- --receipt REVIEW_CONFIG.json > RECEIPT.json
cargo run --offline --release --bin ptlc-review -- --verify-receipt REVIEW_CONFIG.json RECEIPT.json
```

Preserve the emitted receipt bytes, including the terminal newline. Verification
reads at most 16 KiB, reruns the archive checks and compares the resulting bytes.
A successful match returns the digest under `ptlc-nom-resolution-receipt-check-v1`.
The match is evidence that the selected offline review was reproduced. Source
authority and any external endorsement require independent evidence.

### Preflight a receipt before recording a handoff

Use a saved review receipt, the review configuration and separately
selected pins for this attempt.

```sh
ptlc-review --preflight-handoff REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json
```

The pin file is a JSON object with schema `ptlc-nom-handoff-preflight-pins-v1`.
Set `terms_binding` from the prepared agreement and independently select
`receipt_digest`, `journal_checkpoint`, `capture_manifest`, `view_head` and
`producer_selection` as lowercase 32-byte hex strings. Supply the selected
`reference_time`, `maximum_age_seconds`, `minimum_successors`,
`minimum_short_send_successors` and `long_confirmation_seconds` as integers.
The review uses `include_handoff_candidate` and an entry patch window for
the signed long-entry checks. Include `short_confirmation` to check the
independently selected confirmation when preflight produces a handoff
selection. The reference time comes from the caller.

The command replays the receipt byte for byte at the exact checked journal
tail and view head. It returns the four handoff selection identifiers only
when the candidate and signed entry checks pass in that view. An incomplete
or conflicting review, or a recorded unknown handoff, returns no selection.
The command opens both logs read-only and reports `action_permission: "none"`.
The account-pool frontier and authorization require separate evidence.
[Native handoff preflight evidence](evidence/nom-handoff-preflight-native.json).

### Record a selected handoff in the offline journal

Use the same configuration and receipt. Add `record_reference_time` and
`short_confirmation` to the independently retained pins for this attempt.

```sh
ptlc-review --record-handoff-selection REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json
```

This command replays the preflight. If it produces a selection, the command
checks that `short_confirmation` matches the replayed short send. Supply
`short_block_hash` as lowercase 32-byte hex, `short_included_at` with the
momentum's `height` and lowercase 32-byte `hash`, and `short_send_timestamp`
in Unix seconds. The timestamp must be strictly before the agreement's
`E_short`. The result includes the checked confirmation and its expiry.
The command then acquires the exclusive journal lock and the shared view
history lock. It
rechecks that the receipt's journal checkpoint and its producer-pinned view
are both still the current tails before syncing the selection. A historical
view or journal advancement requires a fresh review. The command returns
the new journal checkpoint and the selected identifiers. The journal records
`handoff_outcome_unknown` and the command reports `action_permission: "none"`.
The command does not return the original or contact a node.

Supply the attempted recording's clock reading in Unix seconds at or after
the receipt's `reference_time`. A recording without this field is refused.
Recording applies the selected maximum view age and requires
`record_reference_time + long_confirmation_seconds < E_long` under the journal
and view history locks before appending. The result includes the checked
values in `record_timing`. Read-only preflight can apply the same check when
the field is supplied. The record time comes from the caller and the
confirmation budget comes from the pinned receipt.

Repeating a preflight after that write cannot record another handoff using
the old receipt. If the command is interrupted or reports
`handoff_record_state_unconfirmed`, inspect the retained selection before any
new attempt. The input reference time belongs to the selected
offline review. Account-pool frontier, current chain selection, finality and
transport authority require separate evidence.
[macOS recording evidence](evidence/nom-handoff-selection-record-native.json).

### Inspect a selection after a lost command reply

Use the original configuration, receipt and pre-write pins:

```sh
ptlc-review --inspect-handoff-selection REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json
```

The inspection reads the journal under a shared lock and checks the receipt
against the saved pins, agreement and retained original. It works with the
journal and the saved inputs alone. When `short_confirmation` is supplied,
inspection checks it against the saved receipt and includes the match in its
output. The verified prefix, whole-file digest
and trailing byte count describe the opened journal at inspection time.

| Status | Evidence |
| --- | --- |
| `recorded_match` | A complete selected frame names the exact receipt and follows the pinned pre-write checkpoint. Its phase is `handoff_outcome_unknown`. |
| `record_absent` | This journal ends at the pinned pre-write checkpoint. A restored copy can also yield this result. |
| `incomplete_tail` | The pre-write prefix verifies and trailing bytes remain. Preserve them and use the journal inspection procedure before considering recovery. |

The command refuses a different selected receipt, a legacy frame or a
corrupt complete frame. It checks any independent checkpoint supplied in
the configuration, including a newer checkpoint retained by a separate
observer. For a matching frame, use the original review configuration with
`--check-handoff-receipt` or `--replay-handoff-receipt` and pass the reported
verified checkpoint as the current-tail argument. Transport outcome remains
unestablished and the inspection grants no action permission.
[macOS inspection evidence](evidence/nom-handoff-selection-inspection-native.json).
[Linux inspection evidence](evidence/nom-handoff-selection-inspection-native-linux-arm64.json).

### Check a retained handoff submission exchange

```sh
ptlc-review --check-handoff-submission REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json EXCHANGE.json
```

Use the original review inputs and a JSON object with schema
`ptlc-nom-handoff-submission-exchange-v1`. Supply `request` and `reply`
objects with `path` and `sha256` fields for the exact captured bytes.

The command requires a complete recorded selection. It authenticates
the user send in the single `ledger.publishRawTransaction` request
against the selected block hash and chain. A matching JSON-RPC 2.0
reply with an explicit null result reports `reported_accepted` and
binds both capture digests to the journal checkpoint. The review opens
its inputs read-only and reports `action_permission: "none"`. Signed
archive evidence separately establishes inclusion and contract execution.

After an interrupted submission, use schema
`ptlc-nom-handoff-submission-request-v1` with only the saved `request`
reference. The command authenticates that request against the recorded
journal selection. It returns `rpc_outcome: "unknown"` with
`outcome_reason: "reply_not_retained"` and `transmission: "not_established"`.
Keep the request and any original reply bytes. Use the signed archive
check below to determine placement in the selected view.
[Retained RC3 request replay](evidence/nom-v1a-retained-submission-request.json).
[Live RC3 publication interruption](evidence/rc3-v1a-live-publication-interruption.json).

### Check the selected handoff in a later signed archive

```sh
ptlc-review --check-handoff-inclusion REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json ARCHIVE_CONFIG.json
```

Use the original review inputs and a momentum archive configuration with
`exchange_sha256` and `signed_account_send`. Select the recorded long block
and use the reviewed tip as `earlier`. The archive starts at the original
source's selected anchor and extends past the reviewed tip. The command
rechecks the original producer pins through that tip, then authenticates
the account send in the signed archive. Supply `contract_receive` in the
account selection to check the linked receive and its execution status.

The report binds the exact archive configuration, send placement, journal
checkpoint and original review receipt. A later prefix can report the send
included, outside the selected view, or a different block at its account
position. The review needs only the recorded journal evidence and signed
archive captures. It opens its inputs read-only and reports
`action_permission: "none"`.

### Check both recipient credits for a recorded handoff

```sh
ptlc-review --check-handoff-settlement REVIEW_CONFIG.json RECEIPT.json PREFLIGHT_PINS.json ARCHIVE_CONFIG.json
```

Use the original review inputs and short confirmation pin. Select a signed
momentum archive with `exchange_sha256` and `fixed_recipient_settlement`.
Select both payouts through `earlier` and both recipient credits through
`end`. Supply the checkpoint of the recorded handoff in the settlement
configuration.

The command checks that the archive extends the reviewed tip with the
original producer keys through that tip. It matches the original short
confirmation, verifies that the recorded long Unlock was included later,
and links both payout and account receive pairs to the recorded journal
checkpoint. The report identifies both credit placements in the selected
signed archive and carries `action_permission: "none"`.

### Check a receipt selected for a recorded handoff

Use the original review configuration, the saved review receipt and an
independently retained pin for the current journal tail.

```sh
ptlc-review --check-handoff-receipt REVIEW_CONFIG.json RECEIPT.json CURRENT_JOURNAL_CHECKPOINT
```

The command opens the journal read-only and checks that the canonical
receipt digest matches its selected handoff record. It also checks the
agreement, capture, view, exact retained long original and the recorded
timing and confirmation thresholds against the supplied configuration.
It can perform this check with only the journal and its saved inputs
available. The response reports `handoff_outcome_unknown` and carries
`action_permission: "none"`. Use `--verify-receipt` for an independent replay
of the original offline review against its selected archives and journal tail.
[Native handoff receipt link verification](evidence/nom-handoff-receipt-link-native.json).
[Native handoff policy evidence](evidence/nom-handoff-receipt-policy-native.json).

When the original capture, RPC and view archives are available, replay the
exact saved review after the handoff or view history has advanced.

```sh
ptlc-review --replay-handoff-receipt REVIEW_CONFIG.json RECEIPT.json CURRENT_JOURNAL_CHECKPOINT
```

The command checks the current journal against the independent tail pin
and its recorded handoff selection. It replays the pre-handoff journal and
the original reviewed view head under shared locks and compares the
recomputed receipt byte for byte. Both backing logs must validate in full.
The replay selects evidence only through the recorded checkpoints.
A successful `replayed_match` preserves
`handoff_outcome_unknown` and reports `action_permission: "none"`.
[Native handoff replay evidence](evidence/nom-handoff-receipt-replay-native.json).

### Compare two retained sources

```sh
cargo run --offline --release --bin ptlc-review -- --compare LEFT_CONFIG.json RIGHT_CONFIG.json
```

The command replays both review configurations with shared read-only access.
The selections need distinct source identifiers, matching recovery terms and
the same chain and common anchor. The report includes both verified heads,
the last common momentum and the relation of the left view to the right
view. A matching sequence yields `same`. A strict prefix yields `extension`
or `shorter_prefix`, depending on direction. A different momentum within the
shared height range yields `fork`. Each review retains its own time and depth
policy. Comparing retained sequences leaves source independence, canonicality
and finality to external evidence.

When either review includes an entry patch window, `entry_storage` compares
the long entry at the last common momentum. When both reviews request
`include_reclaim_lock`, it also compares the companion reclaim-lock record.
Each key reports a `match` for equal stored bytes or equal known absence,
a `mismatch` for different known states, and `unobserved` when either side
lacks state evidence. Each known state identifies its last signed change or
the snapshot that supplied it. The comparison uses the common momentum,
including when a later suffix changes either key. Snapshot authority,
canonicality and finality require independent evidence.

### Compare two captures from one retained source

```sh
cargo run --offline --release --bin ptlc-review -- --compare-captures CAPTURE_COMPARISON_CONFIG.json
```

Start with the ordinary review configuration's `directories`, `agreement`
and `history`. Set `schema` to `ptlc-nom-capture-comparison-v1` and supply:

- `capture_manifest.previous` and `capture_manifest.current` as the retained
  manifest digests. Each must select its own checkpoint in the same history.
- `policy.expected_head` and `policy.producer_selection` as the independently
  retained history tail and producer selection.
- `required_journal_checkpoint` as the exact journal tail. The current
  manifest's recorded journal checkpoint must match it.
- Optional `policy.previous_journal_checkpoint` as an independently retained
  checkpoint of the same journal. For a v2 manifest, this must agree with the
  checkpoint recorded in the manifest. The reader uses that recorded checkpoint
  when the caller omits this field. For a v1 manifest, this field selects the
  replay context, with the current tail as the default. Both captures must match
  the candidates in their selected journal states.
- Optional `policy.include_short_admission` to review the short send retained in
  the held journal. The report identifies its recorded receipt digest and
  block hash, whether the earlier journal checkpoint already contained the
  admission, and the exact send and acknowledgment placement in each view.
- Optional `policy.include_credit_evidence` to review the recipient receive
  evidence independently for each capture and each leg.
- Optional `policy.include_prior_receive_placement` to look for a previously
  verified signed recipient receive in the current view, including when the
  current manifest omits that receive.
- Optional `policy.recorded_handoff` to compare the exact recorded long
  handoff. Supply the independently retained `reviewed_checkpoint`,
  `review_receipt_digest`, `original_digest` and `block_hash` from the
  recorded selection. The current manifest must carry the supplied exact
  journal tail.
- Optional `policy.handoff_timing` with a positive `reference_time`, a
  `maximum_age_seconds` bound and a positive `long_confirmation_seconds`
  budget. Each replay uses the same supplied clock and budget. A view within
  the age bound receives the send-confirmed assessment for its own capture.
  A stale view reports its tip time and age with `assessment: null`. A
  reference time earlier than either tip refuses the comparison.
- Optional `policy.minimum_short_send_successors` alongside `handoff_timing`.
  Each capture reports the depth of its exact short confirming momentum at
  its own tip. Stale or unobserved evidence has no counted successors. A
  confirmation at or after the short expiry can still have an observed
  depth, with the timing conflict in the same report. The receipt binds
  the threshold and both sides of the comparison.
  [Native capture depth verification](evidence/nom-capture-short-send-depth-native.json).

When the previous capture verified a short receive rejection, the timing
report includes `previous_short_rejection`. It identifies the exact Unlock,
its confirming momentum, the rejecting receive, and the receive's placement
in the current view. Omitting the receive from the current capture still
leaves the rejection in effect if the exact receive remains included after the
same confirming momentum for the same Unlock. A rollback or replacement of
the receive, or a different send-confirming momentum, leaves the current
timing assessment to the current view. A rejection still requires its separate
policy. The comparison receipt binds the placement and the timing result.
[Native short rejection verification](evidence/nom-prior-short-rejection-native.json).

When both captures omit the receive, set `policy.retained_short_rejection`
to the independently retained manifest digest of a capture that verified the
rejection. This option requires `policy.handoff_timing`. The selected manifest
must carry its journal checkpoint and precede the previous capture in the
same view log. The comparison replays it under its own journal checkpoint
and projects the verified rejection separately into each view. Each placement
uses the same exact Unlock, confirming momentum and receive checks. A missing,
unverified or out-of-order source refuses the explicit selection.

The receipt binds the source manifest, journal and view selections and both
placements. The inventory includes the source manifest and its RPC receipts.
Callers that omit the new option retain the two-capture behavior and receipt
shape. A native macOS ARM64 selection passed 11 cases. The positive
repeated-omission and rollback cases use modeled momentum membership. The
CLI cases cover refusal of an earlier capture without a verified rejection,
an out-of-order selection, a manifest without a journal checkpoint and a
selection without timing policy.
[Native retained rejection verification](evidence/nom-retained-rejection-selection-native.json).

The short admission stays retained when its block is unobserved or a different
block occupies its account position. The recorded receipt digest identifies
the journal entry. External receipt availability and public disclosure require
separate evidence. This review uses the retained journal and view snapshots.

The command holds both shared read locks, requires the current capture at the
selected tail and replays the previous capture at its earlier checkpoint.
The report includes both exact snapshots, the relation of the current branch
to the previous branch and their last common momentum. Each capture reports its
own funding observations, payout and account credit. A null leg indicates that
the manifest omitted that leg. For a prior verified payout, the report checks
the exact parent, child and any observed credit in the current view, including
when the current manifest omitted the leg. This distinguishes a different block
at a known position from a position outside the selected window.

`previous_receive_placement_in_current` includes the prior receive hash and
its exact placement for each leg with an earlier verified signed receive. A
null leg has no earlier verified signed receive. Placement describes membership
of that header. Confirmation of current account credit requires current payout,
recipient, and acknowledgment evidence. The opt-in field is bound in the
comparison receipt and input inventory.

The `recorded_handoff` report compares both captures against one selected
journal record and long original. Each capture keeps its own journal context.
The report shows send, contract receive and credit evidence from each.
When the earlier view
included the send, the report indicates whether the exact confirming
momentum still includes it. It also checks placement of an earlier
verified Unlock receive, including a method error, in the current view.
For a verified long payout it checks the earlier payout and any signed
recipient receive in the current view, including when the new capture
omits them. Historical receive placement and current execution evidence
have distinct fields. The comparison receipt binds both and leaves
transport, finality and action authority unestablished.
[macOS recorded-handoff comparison evidence](evidence/nom-recorded-handoff-comparison-native.json).
[Linux recorded-handoff comparison evidence](evidence/nom-recorded-handoff-comparison-native-linux-arm64.json).

When both compared captures omit the long Unlock receive, also set
`policy.retained_handoff_outcome` to the independently retained manifest
digest that verified its payout or method error. This option requires
`policy.recorded_handoff`. The selected manifest must carry the exact
selected journal tail and precede the previous capture in the same
history. Replaying the source verifies the exact retained long Unlock.

The `recorded_handoff.retained_outcome` section identifies the source
manifest, snapshot, journal checkpoint and verified historical outcome.
It checks the placement of its exact send, contract receive, payout child
and available signed recipient receive in both compared views. Each
placement records whether the send still has the same confirming momentum.
The two captures' own outcome fields keep their original meaning. The
comparison receipt binds the source and both projections, and the
inventory includes the source manifest and its RPC receipts.
[macOS retained handoff outcome evidence](evidence/nom-retained-handoff-outcome-native.json).
[Linux retained handoff outcome evidence](evidence/nom-retained-handoff-outcome-native-linux-arm64.json).

Set `policy.reconcile_retained_handoff_outcome` to `true` with the retained
manifest to compare its execution context with the outcome captured in
each view. The retained context is supported when the exact send remains
in its original confirming momentum, the exact contract receive is
included later, and the view carries no conflicting payout child. A
captured recipient receive can add credit evidence to the same Unlock
outcome. A different captured Unlock result, or a captured reclaim while
the retained payout context still holds, reports `conflicting_outcomes`.
An earlier context with no newly observed Unlock or conflict is
`retained_context_only`. A captured Unlock or reclaim with no supported
earlier context is `captured_outcome_only`. If neither supplies evidence,
the relation is `not_established`.
The receipt binds both classifications and retains their observations.
[macOS retained handoff reconciliation evidence](evidence/nom-retained-handoff-reconciliation-native.json).
[Linux retained handoff reconciliation evidence](evidence/nom-retained-handoff-reconciliation-native-linux-arm64.json).

The result describes the retained windows. It identifies whether the earlier
journal checkpoint came from the manifest or the caller. The manifest digest
binds the recorded bytes. The optional timing policy measures age from each
verified tip. Actual capture time, source authority, canonicality and
finality require separate evidence. Action permission is always `none`.

When requested, the comparison receipt and input inventory also bind the
short admission review and the full handoff timing policy.
[Native capture timing verification](evidence/nom-capture-handoff-timing-native.json).

To retain the comparison for independent replay, preserve the receipt bytes
and both selected manifests, view snapshots, RPC exchanges and journal.

```sh
ptlc-review --capture-comparison-receipt CAPTURE_COMPARISON_CONFIG.json > RECEIPT.json
ptlc-review --verify-capture-comparison-receipt CAPTURE_COMPARISON_CONFIG.json RECEIPT.json
```

The receipt binds the full comparison report, including both capture digests,
the checked view checkpoints and the selected journal state for each capture.
The digest is SHA-256 over the ASCII domain
`Zenon/PTLC/NoM/capture-comparison-receipt/v1`, a zero byte and the compact JSON
of `payload`. Configuration paths stay local. Verification reads up to 16 KiB,
replays the comparison from the independently supplied configuration and
requires exact receipt bytes, including the final newline. A verified receipt
records reproduction of the comparison under the supplied source and authority
selections.

List the exact retained files needed to reproduce a comparison:

```sh
ptlc-review --capture-comparison-inventory CAPTURE_COMPARISON_CONFIG.json > INVENTORY.json
```

The inventory is generated after replay under the shared read locks and
identifies the matching comparison receipt digest. Each file entry includes
its SHA-256 and byte count. The journal and view log entries correspond to
`nom-recovery-v1.log` and `views-v1.log`. Use the snapshot SHA-256 for each
`.nview` name, the manifest SHA-256 for each `.nswap` name, and the receipt
digest for each `.nrpc` name. The view list covers every distinct snapshot
referenced by the view log. The RPC list covers only the two selected manifests'
references and lists shared exchanges once. Keep the configuration separately
with the independently selected pins. The inventory contains no paths or file
contents.

### Collect evidence in one observed window

`exchange::Collection::observe` takes a caller-selected momentum tip and
account block hashes for the supplied legs. It reads the pinned frontier and
momentum page, retrieves up to fourteen account blocks by hash, then reads
the frontier again. Repeated block selections reuse the matched RPC receipt
within the collection. The exact frontier replies and verified account
exchanges feed the existing history and resolution archive.
[Pinned ledger read methods](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/rpc/api/ledger.go).

A changed frontier, missing account block or mismatched funding proof stops
collection before a new checkpoint or resolution manifest. Successfully
matched RPC receipts remain available. After validation, collection syncs
the snapshot and its resolution manifest before committing the checkpoint.
The v2 manifest binds the selected journal checkpoint and the checkpoint
computed for the held view history tail. Ordinary resolution review verifies
that the recorded journal checkpoint belongs to the held journal. If checkpoint
commit reports an error, preserve the snapshot and manifest references in
`CollectionError::HistoryAfterManifest` and reopen the history to check the
outcome. A torn history still refuses reopen.

For a named collection attempt, the writer syncs and reads back the exact
manifest reference before retaining the manifest. The collection regression
sends SIGKILL to a test process after reference sync, after manifest sync and
after checkpoint sync. The first outcome is incomplete until the matching
manifest exists. The second resumes from the retained manifest. The third
reuses the recorded checkpoint. Repeating recovery preserves the history bytes.

`Collection::finish_manifest` can complete a collection offline after a clean
reopen. Supply the digest of the selected `.nswap` file. Collected manifests
carry the exact snapshot digest. For a manifest assembled from retained RPC
reads, `Collection::finish_retained` takes the snapshot and manifest digests.
Both calls verify the producer-pinned snapshot, candidate and account evidence,
and the checkpoint computed from the history tail. Appending a pending v2
checkpoint also requires the recorded journal tail. Repeating the call at the
same committed checkpoint reuses it when the evidence still matches.
These calls supply no fresh RPC observation. Atomic node snapshots and live
finality require independent evidence.

An incomplete HTTP body stops collection with `rpc_reply_incomplete`. This
also applies when the bytes received so far parse as JSON. Earlier complete
account exchanges remain available in the RPC archive. A fresh collection
uses a new attempt identifier and repeats the opening frontier, account
reads and closing frontier. A changed signed frontier refuses the new
checkpoint. [curl transfer exit codes](https://everything.curl.dev/cmdline/exitcode.html).

### Complete a retained collection from the command line

`ptlc-recover` uses the same `directories`, `history`, `agreement` and
`capture_manifest` fields as the review configuration. Use schema
`ptlc-nom-collection-recovery-v1`. Set `policy.producer_selection` to the
independently selected digest. Set `policy.required_checkpoint` to a known
earlier checkpoint when available. For a legacy manifest, supply its exact
snapshot digest in `policy.snapshot`. Both optional fields accept null.

```sh
cargo run --offline --release --bin ptlc-recover -- --check RECOVERY_CONFIG.json
cargo run --offline --release --bin ptlc-recover -- --finish RECOVERY_CONFIG.json
```

`--check` uses shared read-only locks for the journal and view history. It
validates the retained evidence and reports the current history head and
either `append_checkpoint` or `already_recorded`. The check applies to the
history held open during the command. `--finish` shares the read-only journal
lock, takes exclusive ownership of the history, rechecks the selected evidence
and commits at most one checkpoint. Both results give the manifest,
checkpoint and snapshot digests and the observed momentum tip. Errors report
fixed codes. After
`checkpoint_write_outcome_unknown`, reopen the history and recheck the same
manifest to determine whether the checkpoint was committed. An exact repeat
at the same head returns the same result. The command uses local files.

With `LoopbackHttpSource`, open the same private RPC archive directory for
the source and for `Collection::rpc_archive`. Use the source's configured
identifier in the history anchor and its producer selection. The loopback
regression checks exact HTTP request order, retained reply bytes and
read-only review after the listener and writer handles close. A failed
closing HTTP read leaves the matched account exchange in the archive and
stops before the checkpoint or manifest write.

### Collect from a local fixture over HTTP

`ptlc-observe` uses the same `directories`, `history` and `agreement`
fields as the review configuration. Use schema
`ptlc-nom-collection-observation-v1` and omit `capture_manifest`. Supply the
following fields in `policy`.

- `producer_selection` and optional `required_checkpoint` select the known
  producer set and a retained history checkpoint.
- `transport` contains the path to a trusted absolute `curl` executable, a
  numeric loopback `endpoint` with port, and a 32-byte `operator_source` in
  lowercase hex.
- `expected_tip` contains a momentum `height` and `hash`. `first_request_id`
  is the first JSON-RPC identifier for the collection.
- Each selected `short` or `long` leg has a required `create` block hash
  and optional `create_receive`, `unlock_receive` and `recipient_receive`
  hashes. The optional `reclaim` object has a required `send` hash and
  optional `contract_receive` and `funder_receive` hashes.

```sh
cargo run --offline --release --bin ptlc-observe -- --source-id OBSERVATION_CONFIG.json
cargo run --offline --release --bin ptlc-observe -- --pins OBSERVATION_CONFIG.json
cargo run --offline --release --bin ptlc-observe -- --initialize OBSERVATION_CONFIG.json
cargo run --offline --release --bin ptlc-observe -- --collect OBSERVATION_CONFIG.json
```

`--source-id` derives the source identifier from the chosen operator value
and endpoint. `--pins` also computes the producer selection and agreement
digests from the supplied public values. Use its source and producer
digests in `history.source_id` and `policy.producer_selection` after selecting
the producer keys independently.

Provision four distinct private directories before `--initialize`. A fresh
setup uses empty directories and no required checkpoint. Initialization
records the journal header before the producer-pinned history header. A
repeat validates both stores, or completes a clean journal-only setup.
Retained objects, nonempty history directories and required checkpoints
prevent creation of a missing history. These commands use local files.

The collection compares the derived identifier with the configured
source pin before contacting the listener. The command shares the journal
lock, takes exclusive ownership of the history, and retains matched account
replies and the checked view. Its output contains the manifest and
checkpoint references for offline review. If the checkpoint write outcome
is unknown, the error includes the retained manifest and snapshot digests
for `ptlc-recover`. The native test uses an ephemeral loopback fixture with
retained synthetic signed replies. Listener authentication and live chain
qualification require independent evidence.

To recover those references after losing the command output, set
`policy.collection_attempt` to a fresh nonzero 32-byte hex identifier
before collecting. Keep the identifier and original selection. The
collector reserves the attempt before RPC and syncs its manifest,
snapshot and checkpoint references before advancing the history.

```sh
ptlc-observe --collection-progress OBSERVATION_CONFIG.json
ptlc-recover --finish-attempt OBSERVATION_CONFIG.json
```

`--collection-progress` opens the journal and history read-only and verifies the
recorded references with the original plan, producer pins and agreement.
It reports `append_checkpoint` or `already_recorded` when the retained
evidence supports that disposition at the current history head.
`--finish-attempt` uses the same observation config, with exclusive
history ownership and a read-only journal. It rechecks the ordered
account block selections and exact request identities before appending
one pending local checkpoint or reporting `already_recorded`. Both
commands read local files. An incomplete attempt gives no recovery
reference. Each identifier is single-use within its archive, including
after an interrupted write or a failed RPC read.

An already recorded attempt can also be checked after the history advances.
Recovery reads the attempt's exact checkpoint and uses the journal state
recorded in the manifest. The progress report identifies the attempt's
checkpoint separately from the current head. Recovery makes no new entry
for an already recorded attempt. An uncommitted attempt still needs the
history and journal tails that match its original checkpoint and manifest.

Set `policy.track_attempt_accounts` to `true` with a named attempt to
retain the ordered references to matched account reads. The collector syncs
each receipt reference after retaining the exact RPC exchange and before
issuing another read. A read interrupted before its reference was synced
may have an archive object without a reference for this attempt.
`--collection-progress` rechecks the references against the selected source,
request order and block hashes and reports the intact prefix. A torn final
reference contributes only a trailing byte count. An attempt without a
reference file reports `account_progress: null` when the option is selected.
These references provide no recovery manifest, chain inclusion or permission
to reuse the attempt identifier.

If a history record was only partially written, inspect the original
read-only and copy its verified prefix to a new private directory.

```sh
ptlc-recover --inspect-history OBSERVATION_CONFIG.json
ptlc-recover --recover-history-copy OBSERVATION_CONFIG.json NEW_DIR LOG_SHA256 EXPECTED_TAIL
```

The copy requires the exact source log digest and the selected verified
tail. The inspection reports these as `source_log_sha256` and
`verified_prefix.tail`. The log digest includes the incomplete bytes.
For an interrupted first record, the verified tail is the hash of the
producer-pinned history header.
The source log stays intact. Every complete record and signed snapshot
must verify, and the destination must be new.

With `policy.collection_attempt` set, recovery also verifies the sealed
attempt and requires the incomplete bytes to match the start of that
attempt's expected checkpoint record. The copy carries its pending
snapshot without recording the checkpoint. Point the original observation
configuration's `directories.view_history` at the copy and use
`--finish-attempt` to verify and commit the checkpoint there.

The native suite also applies a file-size limit to a separate recovery
process. Its checkpoint write stops partway through the actual history
record. Recovery copies the verified prefix and finishes the sealed
attempt in the copy, preserving the original partial bytes.

### Inspect a short witness

`ptlc-observe --find-short SCAN_CONFIG.json` uses schema
`ptlc-nom-short-observation-v1` with the observation configuration's
`directories`, `history` and `agreement`. The policy supplies
`producer_selection`, optional `required_checkpoint`, `transport`,
`first_request_id`, `known_hashes`, `sender` and `first_account_height`.
`sender` is a 20-byte address in lowercase hex. The scan checks up to eight
known hashes, four sender pool pages and one account history window.

The command verifies a matched public short witness and retains the exact
RPC exchange. Its report contains the receipt and account block digests.
The journal and view history are opened with shared read-only locks. The
inspection invokes public completion verification. An empty result measures
only the queried replies. Source authority, disclosure outside those replies
and chain inclusion require separate evidence.

### Record and replay a complete short scan

```sh
cargo run --offline --release --bin ptlc-observe -- --record-short-scan SCAN_CONFIG.json
cargo run --offline --release --bin ptlc-observe -- --verify-short-scan SCAN_CONFIG.json TRANSCRIPT_DIGEST
```

The recording command uses the same bounded scan and retains each exact
request and reply in a private `.nscan` file under `directories.captures`.
It reports the transcript digest after the scan and durable retention
complete. The bound is thirteen exchanges. The digest commits the full
selected scan window and agreement together with the exchange bytes.

If the scan returns an error after receiving bounded replies from the
selected source, the recorder retains those replies in an incomplete
transcript. The command exits with an error and reports its digest, the
number of captured responses and the failure code. Incomplete transcripts
are refused by both scan replay and short receipt verification. The
recorder commits at the end of the attempt. A process killed before that
point can lose its in-memory responses.

The scan rechecks the recovery journal before reporting a match or an empty
result. If this final check fails, captured replies remain incomplete
evidence. Receipt review checks the journal again before reporting whether
it contains the selected charge.

For durable progress, set `policy.short_scan_attempt` to a new, nonzero
32-byte hex identifier before recording. The scanner creates a private
`.nscan-attempt` file and syncs each bounded response before requesting
the next. It never resumes or replaces an existing attempt. Keep the
identifier with the scan configuration.
The recorder reads back the synced attempt under its exclusive lock and
returns a transcript digest only when the stored bytes match.

```sh
cargo run --offline --release --bin ptlc-observe -- --short-scan-progress SCAN_CONFIG.json
```

The progress command checks the retained frame chain. An unsealed attempt
or torn final frame reports only its intact prefix. A sealed attempt
reports a transcript digest. With the same attempt identifier configured,
`--verify-short-scan` and transcript-backed `--verify-short` require
a complete seal and the exact digest. The format protects responses
synced before process termination. Source authority and responses
outside that retained prefix still require independent evidence.

Replay checks the transcript digest and window, runs the same query
sequence over the saved bytes, and requires every exchange to be consumed.
It renders the same result without contacting the source or modifying
the journal. A matched receipt in this mode refers to the exchange inside
the transcript. The separate `--find-short` mode retains an individual
RPC receipt for `--verify-short`. Source authority and observations outside
the transcript require independent evidence.

### Recheck a short witness receipt offline

```sh
cargo run --offline --release --bin ptlc-observe -- --verify-short SCAN_CONFIG.json RECEIPT_DIGEST
```

Use the original scan window and the receipt digest reported by
`--find-short`. The command reopens the exact request and reply from the
archive and verifies the public witness against the selected terms. With
`policy.required_checkpoint`, it reports the matching account header's
membership in that precise producer-pinned view. Without a checkpoint
selection, the membership status is `not_checked`. A receipt covers its
retained exchange. Coverage of earlier attempts and finality require
separate evidence.

To select a matched receipt from a complete scan, use its reported
`receipt` digest with `--verify-short` and set
`policy.short_scan_transcript` to the reported `transcript` digest.
The command replays the whole scan before comparing the selected witness
with the journal and any requested view checkpoints. The response
includes the transcript digest. This path reads the witness from the
transcript without creating a second archive copy.

The `journal` report gives the reviewed recovery phase and whether the
receipt is unrecorded, matches the exact short RPC charge, or differs
from the charge. Exact matching checks the receipt digest, node block
hash, capture digest and original JSON bytes. Set
`policy.require_journal_match` to true to require an exact charge.
A matching charge can report `recovery_outcome_unknown` after an
interruption. Verification leaves the journal read-only.

With `required_journal_checkpoint`, the report includes the selected prefix
in `journal_checkpoints.required` and the exact tail used to check the charge
in `journal_checkpoints.reviewed`. This applies to both archived exchanges and
replayed scan transcripts.

For two-checkpoint reconciliation, also set `policy.baseline_checkpoint` in
the verification configuration. The baseline must precede or equal
`required_checkpoint` in the retained history, even when the selected
momentum height decreases. The report gives the branch relation and the
account position in each checked view. A matching block, an unobserved
position and a different block at that position have separate results.

The offline rollback regression replays two producer-pinned momentum
frontiers from the retained corpus. It checks that both embedded contract
account headers remain included after the first pop and that the unsigned
synthetic frontier after the second pop is refused. A retained short
witness with matching signed momentum inclusion remains unestablished.
[Source fixture](https://github.com/edgepillar/ptlc-research/blob/a1da6f19391d435cc17c40a816093dbf5abf7214/compatibility/fixtures/nom_multi_rollback_v1.json)

## Storage

Setup uses a separate `create` operation. Reopen requires a private regular
file and exclusive advisory ownership. It checks the agreement, record hash
chain and state transitions. Reopen syncs a valid journal before making its
state available. A torn tail refuses reopen and remains available for
diagnosis. The caller provisions and protects the directory against
deletion, rollback or replacement. The hash chain detects corruption and
can be checked against an independently held digest. An I/O failure during
append makes the in-memory owner refuse further use until the journal is reopened.
Open handles recheck the journal bytes before reporting state or returning
recoverable material. An append verifies the synced bytes before advancing its
checkpoint and in-memory recovery phase.

Read the current journal digest without connecting to an RPC endpoint.

```sh
cargo run --offline --release --bin ptlc-observe -- --journal-checkpoint OBSERVATION_CONFIG.json
```

Use the same observation configuration to inspect the retained phase after
restarting an interrupted process.

```sh
cargo run --offline --release --bin ptlc-observe -- --journal-status OBSERVATION_CONFIG.json
```

The status report includes the reviewed checkpoint and any required journal
checkpoint. It opens only the journal and reports the stored phase without
advancing recovery or exposing completion or handoff bytes.
On failure, `journal_busy` indicates a held exclusive lock.
`journal_agreement_mismatch`, `invalid_journal` and
`journal_unavailable` identify mismatched terms, rejected storage or journal
bytes, and a missing journal path, respectively.

Review the recorded identity of the long original before or after an explicit
handoff attempt.

```sh
cargo run --offline --release --bin ptlc-observe -- --journal-long-original JOURNAL_OR_OBSERVATION_CONFIG.json
```

The report binds the original's SHA-256 and NoM block hash to the verified
journal checkpoint and phase. It returns only identifiers under a read lock.
An absent long original yields `long_original_unavailable`.

To compare the retained long original against two archived chain views, set
`policy.required_checkpoint` to the selected view checkpoint in the
observation configuration and supply the baseline checkpoint.

```sh
cargo run --offline --release --bin ptlc-observe -- --verify-long-view OBSERVATION_CONFIG.json BASELINE_CHECKPOINT
```

The baseline must precede or equal the selected checkpoint in the same
producer-pinned history. The report includes both positions, the branch
relation, and the journal's verified handoff phase. The comparison reads
both stores under shared locks. Canonicality, receive execution and payout
require separate evidence.

Compare two local journal copies using their observation configurations.

```sh
cargo run --offline --release --bin ptlc-observe -- --compare-journals LEFT_CONFIG.json RIGHT_CONFIG.json
```

Both copies must validate under the same terms and meet any required
checkpoint in their configuration. The report includes their latest
common checkpoint, each copy's tail and phase, and one of `same`,
`left_is_prefix`, `right_is_prefix` or `diverged`. The relation describes
the retained histories. Use an independently held checkpoint to establish
which history satisfies the operator's recovery policy.

For a file with an incomplete final frame, inspect the verified prefix.

```sh
cargo run --offline --release --bin ptlc-observe -- --inspect-journal JOURNAL_OR_OBSERVATION_CONFIG.json
```

The report gives the last verified checkpoint and phase, the verified byte
count, and the trailing byte count. The `journal_sha256` field identifies
the whole inspected file, including its trailing bytes. To check a retained
copy against a previously recorded digest, pass that digest as a second
argument after the configuration. A mismatch returns `journal_digest_mismatch`.
A required checkpoint must belong to the verified prefix. The command leaves
the whole file intact. Recovery and ordinary journal review require a complete
journal.

The journal review commands also accept a smaller configuration with
`schema` set to `ptlc-nom-journal-review-v1`, `journal` set to the journal
directory, the original complete `agreement` object, and optional
`required_journal_checkpoint`. A comparison can mix this format with the
observation configuration format.

Keep the returned `journal_checkpoint` outside the journal's backup and
restore boundary. Give a trusted digest as the top-level
`required_journal_checkpoint` in an observation, short witness scan,
review or collection recovery configuration. The reader requires that
digest in the validated journal prefix and accepts subsequent valid
records. A coherent restore older than the supplied digest is refused.
A restore that also replaces the independent digest can still pass.
`RecoveryJournal::open_with_checkpoint` provides the same check for an
exclusive writer. The read-only command does not sync the journal.

Journal, view history and retained archive owners explicitly release their
advisory locks when dropped. A duplicated descriptor can outlive its owner
without delaying subsequent access. Independently opened readers and writers
still obey the shared and exclusive lock rules.

The engine opens the selected storage directories and files with
`O_NOFOLLOW` on the final path component. Directory opens also require
`O_DIRECTORY`. Regular-file opens use `O_NONBLOCK` and retain the
mode, inode and advisory lock checks. Directory paths are normalized
lexically before those checks. The caller controls the ancestor paths.

## Offline tests

Cargo fetches [`ptlc-crypto-core`](https://github.com/edgepillar/ptlc-crypto-core/tree/e15047b2528740d420e305d327646985052407fe)
from the Git revision pinned in `Cargo.toml`; no sibling checkout is required.
Make the dependency sources available locally first, for example with
`cargo fetch --locked`. Apart from the core's Git source entry, the tracked
`Cargo.lock` holds the dependency resolution from the [previous main qualification](https://github.com/edgepillar/ptlc-swap-engine/actions/runs/47543294302).
Use the source and workspace pins in the [recovery review](NOM_RECOVERY_REVIEW.md#source-selection)
when reproducing its historical results. Set `TMPDIR` to a
dedicated scratch directory. The tests use copies of the core's synthetic account-block
fixtures and local JSON projections of the same signed fields. The recovery
journal tests kill a child holding the journal lock after each durable
transition from short charge through handoff. They also replay a sealed scan
receipt after the short charge survives process termination and check that
recovery remains unknown.
A file-size limit in a separate test process exercises a partial charge
write. Reopening rejects the torn journal and preserves its bytes.
The HTTP tests also require curl and use synthetic replies over an ephemeral
loopback listener. Set `PTLC_TEST_CURL` to select a trusted executable explicitly.

```sh
cargo test --locked --offline --release
```

[Native recovery journal verification](evidence/nom-recovery-journal.json).
[Native RPC witness verification](evidence/nom-rpc-witness.json).
[Native attempt scan verification](evidence/nom-attempt-scan.json).
[Native loopback HTTP verification](evidence/nom-loopback-rpc.json).
[Native momentum view verification](evidence/nom-momentum-view.json).
[Native payout-path verification](evidence/nom-payout.json).
[Native view-history verification](evidence/nom-view-history.json).
[Native funding observation verification](evidence/nom-funding.json).
[Native exchange observation verification](evidence/nom-exchange.json).
[Native exchange reconciliation verification](evidence/nom-reconciliation.json).
[Native account custody verification](evidence/nom-account-custody.json).
[Native account RPC verification](evidence/nom-account-rpc.json).
[Native plain reclaim verification](evidence/nom-plain-reclaim.json).
[Native combined resolution verification](evidence/nom-resolution.json).
[Native combined resolution custody verification](evidence/nom-resolution-custody.json).
[Native producer pin verification](evidence/nom-producer-pins.json).
[Native head and depth review verification](evidence/nom-head-review.json).
[Native offline review command verification](evidence/nom-review-cli.json).
[Native read-only review verification](evidence/nom-read-only-review.json).
[Native reproducible review receipt verification](evidence/nom-review-receipts.json).
[Native bounded collection verification](evidence/nom-collection.json).
[Native loopback collection and offline replay verification](evidence/nom-collection-loopback.json).
[Native collection interruption and offline completion verification](evidence/nom-collection-restart.json).
[Native manifest-only recovery and legacy compatibility verification](evidence/nom-collection-manifest.json).
[Native offline recovery command verification](evidence/nom-recovery-cli.json).
[Native read-only recovery check verification](evidence/nom-recovery-preview.json).
[Native journal and archive lock lifetime verification](evidence/nom-lock-lifetime.json).
[Native local HTTP observation command verification](evidence/nom-observation-cli.json).
[Native local archive initialization verification](evidence/nom-observation-setup.json).
[Native retained source comparison verification](evidence/nom-source-comparison.json).
[Native collection process interruption verification](evidence/nom-collection-crash.json).
[Native read-only short witness inspection verification](evidence/nom-short-inspection.json).
[Native offline short receipt verification](evidence/nom-short-receipt.json).
[Native short receipt checkpoint reconciliation verification](evidence/nom-short-reconciliation.json).

Application and core use remain **NO-GO**. Observation authentication, chain
inclusion, reorg reconciliation and settlement require separate evidence.

Licensed under either MIT or Apache-2.0 at your option.
