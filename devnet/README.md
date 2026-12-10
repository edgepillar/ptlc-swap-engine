# Local RC3 devnet

The runner starts the five stock devnet roles for a read-only smoke test.
It selects go-zenon `0.0.11-rc3` at
[`d44923bb3407adb8fe7649d33e6b4e47af861cd7`](https://github.com/zenon-network/go-zenon/tree/d44923bb3407adb8fe7649d33e6b4e47af861cd7).
The roles use an internal Compose bridge and in-memory chain data. The
Compose plan has no published host ports, bind mounts or persistent data
volumes. The runner refuses a project name with existing resources.

The plan check resolves the effective Compose model without contacting the
daemon.

```sh
python3 -B devnet/runner.py plan --project ptlc-rc3-local
python3 -B -m unittest discover -s devnet
```

The unit tests simulate the Docker responses. They cover rejection of an
existing project, a mismatched image, a published port and a mismatched
genesis. They also check that staged startup withholds the relay roles if
the pillars fail to converge, and that readiness refuses a changed
checkpoint even when all five roles agree on a replacement.

## Account fixtures on pinned upstream revisions

The [offline qualification workflow](../.github/workflows/qualification.yml)
runs the same account and codec tests on RC3 and a pinned go-zenon `dev`
revision. Each job verifies its upstream commit and Go version before
staging the fixtures. Four account tests cover v1a Unlock, Reclaim and
payout receipt, along with v1b Create, Unlock, Reclaim and refund credit.

The local `dev` run verified the stock source tree and passed the four
selected tests on Go 1.27.4 for macOS ARM64. The fixture results qualify
account-block construction and selected validation checks. Live protocol
execution and independent review have separate evidence requirements.
[Pinned dev fixture evidence](../evidence/stock-dev-account-fixtures.json).

The codec test uses the engine's byte-identical copy of the [published Rust original-byte corpus](https://github.com/edgepillar/ptlc-crypto-core/blob/e15047b2528740d420e305d327646985052407fe/tests/nom_original_v1.json)
at the engine's pinned core revision, `fixtures/nom_original_v1.json`. Go verifies the block hashes and
account signatures of the 12 selected originals. Re-serialization keeps
eight byte sequences and produces canonical bytes for four accepted
protobuf variants. Rust's existing original-byte tests verify the SHA-256
of each supplied encoding separately from its block hash.
[Go and Rust codec evidence](../evidence/nom-original-codec-parity.json).

## Run the isolated RC3 smoke test

For a runtime check, supply an already built local image tagged
`ptlc-go-zenon:0.0.11-rc3`, its exact image ID, and a separately computed
stock genesis momentum. Build from the selected upstream tree with image
labels `org.opencontainers.image.revision` and `org.zenon.source-tree`.
The expected tree is `6e76b81ca56a1fca3c5de172319681bc371801c9`.
The pinned [genesis helper](https://github.com/zenon-network/go-zenon/tree/d44923bb3407adb8fe7649d33e6b4e47af861cd7/test/devnet/genesishash)
computes the momentum from the pinned stock genesis. Keep source, image and
build inputs under the operator's local custody.

The candidate image importer combines the pinned stock source archive, a
recorded static Linux ARM64 CGO build of `znnd`, and the BusyBox and musl
files from the retained Linux boot capsule. It checks the input digests,
compares the stock genesis bytes with the build record, and imports the
image on the selected local Docker socket. The packaged image uses a
minimal runtime filesystem. Keep its stock devnet account assets private.

```sh
python3 -B devnet/import_image.py --socket "$DOCKER_SOCKET" \
  --source "$RC3_SOURCE_ARCHIVE" --boot-capsule "$LINUX_BOOT_CAPSULE" \
  --node "$RC3_NODE_BINARY" --node-record "$RC3_BUILD_RECORD"
```

```sh
python3 -B devnet/runner.py start --project ptlc-rc3-local \
  --socket "$DOCKER_SOCKET" --image-id "$IMAGE_ID" --genesis-momentum "$GENESIS_MOMENTUM"
```

The runtime check verifies every container's image and compares each role's
genesis hash with the independently selected value. Its RPC requests read
the frontier and the first momentum from inside each container. A successful
result reports `READ_ONLY_READY`. This milestone covers local startup and
read-only chain observation. Swap execution and application readiness keep
their own acceptance gates. Keep any failed project available for diagnosis
and use a fresh project name for a new run.

Add `--staged` to start the three pillars first. The relay roles start once
the pillars have reported the selected genesis and agree on the exact
momentum at height 2. The runner allows up to 150 seconds for the pillars
to converge at this height. It pins their first shared checkpoint and
returns `POST_GENESIS_AGREEMENT` after all five roles report that same
height-2 hash. This check measures early catch-up in the isolated devnet.
Fresh staged and simultaneous runs need separate Docker daemons when they
use the same stock bridge subnet.

Use `observe` on an existing staged project with the checkpoint hash
recorded at startup. The command checks the running containers, image,
internal network, genesis and checkpoint before comparing all five roles
at the lowest observed frontier height.

```sh
python3 -B devnet/runner.py observe --project ptlc-rc3-local \
  --socket "$DOCKER_SOCKET" --image-id "$IMAGE_ID" \
  --genesis-momentum "$GENESIS_MOMENTUM" --checkpoint-hash "$CHECKPOINT_HASH"
```

`SHARED_PROGRESS_OBSERVED` requires the same hash on all five roles at a
height above the checkpoint. `CHECKPOINT_ONLY` means the lowest frontier
is still at the checkpoint. `LATER_MOMENTUM_DISAGREEMENT` means at least
two roles reported different hashes at the sampled height. Read the
`runtime` and individual frontier heights even when the command completes
successfully. A shared height only records an observation of local chain
progress.

Add `--ptlc-state` to read the reported PTLC spork state on each role.
The check matches the RC3 spork ID in a complete inventory from
`embedded.spork.getAll` and records the momentum before and after that
read. An incomplete or ambiguous inventory is refused. A role whose
momentum changes during the read reports `FRONTIER_CHANGED`. Treat a
`REPORTED_ACTIVE` result as RPC telemetry at the sampled frontier.
The `shared_reported_ptlc_spork` result requires all five roles to report
the same exact frontier and PTLC status. A moving frontier, different
frontiers, or inconsistent activation and enforcement fields produce
`UNRESOLVED` with a reason. The individual reports remain available.
The report grants no authority to start a swap.

## Qualify an isolated PTLC genesis candidate

RC3 materializes `SporkConfig.Sporks` into the spork contract's initial
state. The stock fixture uses chain identifier 69 and does not seed the
PTLC spork. An isolated candidate uses synthetic chain identifier
69138001 and seeds the existing RC3 PTLC identifier with enforcement
height 2. RC3 excludes height 1 when it evaluates spork enforcement.
[Genesis spork materialization](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/genesis/account_block.go#L161-L169).
[Enforcement predicate](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/momentum/embedded.go#L152-L172).

In a private managed copy of the pinned source, stage the
[genesis test overlay](genesis_candidate_test.go.txt) as
`chain/genesis/research_ptlc_genesis_test.go` and run the native
`TestPtlcDevnetGenesisCandidate` test. The test uses the RC3 JSON loader
for both stock and candidate inputs. Its unseeded control uses the same
chain identifier as the candidate to check that seeding changes the
genesis hash. The test also checks the stored spork record and its
enforcement predicate on an in-memory ledger at heights 1 and 2. The
height-2 record is modeled. The resulting evidence concerns genesis
materialization and enforcement logic. Starting an isolated chain and
collecting actual delayed or rejected PTLC receives have separate gates.
[Native genesis candidate qualification](../evidence/rc3-native-ptlc-genesis-candidate.json).

Use `devnet/prepare_genesis.py --source "$RC3_SOURCE_ARCHIVE"` under the
approved task store to retain the isolated genesis bytes. Capture stdout
with the candidate SHA-256 from the native qualification. The preparer
reads only the pinned stock genesis from the archive, applies the
candidate configuration and emits bytes only if their digest matches
the native result. The emitted configuration is a private devnet input.
[Byte-exact preparation record](../evidence/rc3-private-genesis-preparation.json).

Use `devnet/prepare_genesis.py --layer-from "$PTLC_GENESIS"` under the
same task store to package the retained genesis. The uncompressed tar
changes only `devnet/genesis.json`. Its SHA-256 is the layer DiffID. The
qualification places that DiffID after the pinned stock image's DiffIDs
and calculates the expected derived ChainID. A derived image needs an
image manifest and configuration bound to the same layer sequence.
The RC3 entrypoint copies the layer's genesis when it first seeds a
role's data directory, so the candidate belongs to a fresh project.
[OCI layer and ChainID definitions](https://github.com/opencontainers/image-spec/blob/v1.1.1/config.md#layer-diffid).
[Pinned RC3 entrypoint](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/docker/devnet/entrypoint.sh#L13-L18).
[Private layer verification](../evidence/rc3-private-genesis-layer.json).

Use `devnet/prepare_candidate_image.py --layer "$PTLC_GENESIS_LAYER"`
to produce the private build context. Its Dockerfile selects the local
parent by image ID and adds the qualified genesis. The candidate image
uses the separate tag `ptlc-go-zenon-ptlc:0.0.11-rc3`. The build used
the local legacy builder with pulling and build networking disabled.
Docker repacked the added layer, which produced a new DiffID. A
read-only, network-disabled container in the created state returned the
exact native-qualified genesis bytes and file mode `0600`. The probe
was removed after readback without a node process starting.
[Docker local tar handling](https://docs.docker.com/reference/dockerfile/#adding-local-tar-archives).
[Derived image qualification](../evidence/rc3-derived-local-ptlc-image.json).

Use `devnet/plan_candidate.py --project "$PTLC_PROJECT" --socket "$DOCKER_SOCKET"`
to validate and retain the candidate Compose model. It verifies the
local image ID and layer sequence, checks that the project owns no
resources and compares the candidate subnet with the daemon's network
inventory. Docker resolves the model to five roles on the internal
`192.168.244.0/24` bridge. The model uses the immutable image ID, the
libp2p configuration for this subnet, tmpfs chain data and no published
ports. The check is a preflight for the sampled daemon state. The
qualification includes expected role configuration digests for a future
runtime comparison.
[Docker Compose model resolution](https://docs.docker.com/reference/cli/docker/compose/config/).
[Candidate Compose preflight](../evidence/rc3-candidate-compose-preflight.json).

The retained preflight report is the input to `stage_candidate.py`.
The `create` mode rechecks the current image, network inventory and
Compose model before creating the five roles. The `verify` mode checks
the existing role IDs, creation state, network assignments, image,
memory and tmpfs settings, restart policy and port bindings. Both
modes use the same private report, selected by its SHA-256 and size.
The qualification found all five roles in `created` state with no
prior start. The internal bridge and these containers remain staged
for the candidate.
[Docker Compose create](https://docs.docker.com/reference/cli/docker/compose/create/).
[Staged candidate verification](../evidence/rc3-staged-local-ptlc-candidate.json).

Use `devnet/observe_candidate.py --plan "$PTLC_COMPOSE_RECEIPT"` with
`--staged "$PTLC_STAGING_RECEIPT"` and `--socket "$DOCKER_SOCKET"`.
It verifies the exact staged bridge and role identities first. A
created project reports `NOT_STARTED` without any RPC. A partly
running project reports `INCOMPLETE`. With all five roles running,
the observer uses the full staged container IDs to check each
generated configuration and genesis before collecting PTLC telemetry
at the sampled frontiers. The running path has simulated coverage.
The actual staged observation returned
`NOT_STARTED`.
[Candidate observer qualification](../evidence/rc3-read-only-candidate-observer.json).

To match running telemetry to signed history, supply an optional
`candidate_observation` in the archive review plan or config. Its
`path` and `sha256` identify the retained observer output. Its
`image_id` and `compose_plan_sha256` select the expected candidate.
Use a height-1 archive anchor and the pinned genesis producer input.
The native reader checks the chain, genesis, scope and each role's
exact reported frontier against verified momentum IDs. The frontiers
can differ across roles when each sample belongs to the signed archive.
It reports whether all five roles observed the PTLC spork as active at
the same enforcement height. The result describes the reports from
those sampled frontiers. Source authority and finality remain separate.
[Candidate observation binding and staged inspection](../evidence/rc3-candidate-telemetry-archive-binding.json).

The `plan` mode of `devnet/start_candidate.py` checks the same receipts
before presenting the startup order. Startup uses the exact staged
container IDs in four groups. The first pillar selects momentum 2.
Readiness, configuration and checkpoint reads use the same exact
container IDs. Before a new batch starts, each active role must still
match the selected momentum. Each newly started group must also
match that momentum and the selected genesis and configuration.
A mismatch holds the remaining roles. The native Docker preflight
verified the five created roles. Group startup and the mismatch path
were exercised through simulated Docker calls.
[Docker container start](https://docs.docker.com/reference/cli/docker/container/start/).
[Pinned startup qualification](../evidence/rc3-candidate-pinned-startup-plan.json).
[Exact container readiness and checkpoint qualification](../evidence/rc3-candidate-pinned-readiness.json).

## Capture a signed momentum page

Use `capture_page.py` with an exact JSON-RPC
`ledger.getMomentumsByHeight` request for up to 64 successors of a
selected anchor. It checks the isolated local role, image, genesis and
anchor. It reads the historical anchor and page end before and after
the query. The returned page must match both selected hashes. Add
`--end-hash` when the last momentum was selected independently.
The command forwards the request bytes as supplied and emits the
original reply on stdout after these checks. Capture stdout through
the approved task store and keep the original request beside its
evidence reference.

```sh
python3 -B devnet/capture_page.py --project ptlc-rc3-local-libp2p \
  --transport libp2p --socket "$DOCKER_SOCKET" --role rpc \
  --image-id "$IMAGE_ID" --genesis-momentum "$GENESIS_MOMENTUM" \
  --anchor-hash "$ANCHOR_HASH" --request "$ARCHIVE_REQUEST"
```

Use the [Rust archive reader](../NOM_RECOVERY_DELTA_REVIEW.md#check-the-archived-placements-without-a-test-overlay)
to recompute the momentum hashes and check the signatures against the
selected producer pins. A separate local role can supply a comparison
page for the same interval. Authority and finality require their own
evidence.

For the PTLC candidate, use `capture_candidate_page.py` with the retained
Compose and staging receipts and the same exact page request. The capture
checks the selected role identity and uses its full staged container ID
for the running configuration, genesis, anchor, page end and page reads.
For the first page, use the genesis hash as the anchor and start at
height 2. A single-successor page can pin its end to the height-2
checkpoint from startup.
An actual check of the created candidate role refused the capture before
issuing an RPC. After staged startup, all five roles agreed on momentum 2
and reported PTLC enforcement at that height. The `rpc` and `observer`
roles returned the same signed successor in separate JSON-RPC exchanges.
The native archive reader checked the producer key against the selected
genesis, verified the signature and both exchanges, and reproduced the
receipt. A follow-up sample initially found all five frontiers at height 2
with four peers per role. A subsequent check found the same height-64
momentum on all five roles. The same two capture roles corroborated 63
signed successors from three genesis-declared producers, and the native
reader reproduced the receipt. The live timed swap scenarios remain pending.
[First signed candidate page](../evidence/rc3-candidate-first-signed-page.json).

A read-only capture through the updated stock RC3 path matched all 64
records of the previously verified genesis-linked page. The comparison
excluded the query-time frontier count.
[Endpoint pin and stock page qualification](../evidence/rc3-stable-momentum-page.json).

## Prepare the funded v1a accounts and first Creates

The [funded genesis overlay](v1a_genesis_test.go.txt) reads the exact
qualified PTLC candidate genesis and creates a separate chain with
identifier `69138002`. It redistributes the stock synthetic reserve
without changing either token supply. The two synthetic accounts each
receive 20 ZNN, 200 QSR and the RC3 maximum fused QSR allocation. RC3
loads the resulting genesis, checks the supply and materializes the
liquid balances and fusion records. The PTLC spork uses enforcement
height 2.

Stage the funded genesis overlay alongside
[`genesis_candidate_test.go.txt`](genesis_candidate_test.go.txt) in
`chain/genesis` of the pinned RC3 source. Select the original candidate
with `PTLC_V1A_BASE_GENESIS` and run `TestPtlcV1aFundedGenesis`. To retain
the resulting bytes, set `PTLC_V1A_FUNDED_GENESIS` to a fresh managed task
path. The output is local test data. Keep the original PTLC candidate
and its archive available for comparison.

The [first Create overlay](v1a_create_test.go.txt) prepares Alice's long
leg for Bob and Bob's short leg for Alice. It checks the funded chain
identity, the selected momentum, the account heads, expiry ordering
and fused-only plasma quotes. It uses RC3's native Create ABI and
validates the selected point locks before signing the account-block
hashes. Run `TestPtlcV1aPreparedCreates` for the native checks. Set
`PTLC_V1A_CREATE_PLAN` to a retained plan to materialize the two signed
first sends. Submission requires a fresh check against the candidate's
current momentum, account heads and plasma quotes.

All five funded roles reached the same height-2 checkpoint. Two roles
confirmed both genesis accounts and returned matching fused-only quotes.
The native overlay produced two signed Creates whose calldata matched
the quoted bytes. The captured plan and signed drafts remain available
for offline inspection.
[Funded v1a Create preparation](../evidence/rc3-v1a-funded-create-preparation.json).

### Submit and verify the first funded pair

The [submission runner](submit_v1a_creates.py) uses four digest-bound
references in a selection with schema
`ptlc-rc3-v1a-create-submission-selection-v1`. The references are
`staging`, `runtime_pins`, `signed_pair` and `funded_genesis`. Each
contains a `path` and `sha256`. Use the corrected configuration pins
from runtime startup and an independently verified post-bootstrap
pair. The selected socket belongs to the isolated fixture daemon.

The runner checks that both roles can still read the selected
acknowledgment, the account heads and current fused-only quotes.
Run the `check` mode to perform those reads. The `submit` mode uses the
same checks and requires the fixture's private journal directory. It
syncs a pair intent with an unknown outcome, then syncs each exact
request before making the RPC call. It retains each reply and refuses
to reuse the journal for another submission. If a reply is missing,
look up the recorded block hash before deciding whether the fixture
needs recovery.

The first funded run sent both Creates after shared progress. Two
roles observed both sends in momentum 30 and both successful contract
receives in momentum 31. The signed archive reader replayed all four
placements. The [native adaptor fixture](v1a_adaptor.rs.txt) prepared
the public pre-signatures and the short completion for those two
entries. Long completion still requires an admitted short disclosure.
[First live funding evidence](../evidence/rc3-v1a-first-live-funding.json).

### Prepare fixture actions and observe an expired short-leg reclaim

Stage the [action overlay](v1a_action_test.go.txt) alongside the three
genesis and Create overlays in the same pinned RC3 package. Run
`TestPtlcV1aPreparedActions` to check the fixed-recipient Unlock and
the creator-only Reclaim. The Unlock requires a valid BIP-340 completion
for the selected entry and recipient. The Reclaim requires a selected
momentum timestamp at or after expiry. Both require the funded fixture
identity, the selected account head and a fused-only plasma quote.
`PTLC_V1A_ACTION_PLAN` selects a bounded plan for native preparation.
It emits the account-block JSON and its exact serialized bytes.

The first short leg expired before an Unlock was submitted. The local
qualification synced an `OUTCOME_UNKNOWN` intent and retained the exact
native block and RPC request before its one Reclaim submission. Both
roles placed the send at momentum 127 and its successful contract
receive at 128. They found the 1 QSR payout in Bob's unreceived blocks
and returned the RC3 missing-entry error for the reclaimed lock. The
payout needs a separate account receive for liquid credit. Early long
release on an authenticated short Unlock remains to be exercised.
[Short-leg reclaim evidence](../evidence/rc3-v1a-short-reclaim.json).

### Prepare a follow-up pair on the funded chain

Set `AccountHead` with the observed hash and height for each leg in a
follow-up `PTLC_V1A_CREATE_PLAN`. Both heads must be past genesis and
must belong to the same selected fixture. The original first-send plan
continues to use `GenesisAccountBlock` for each leg. The native overlay
refuses mixed plan forms and builds each successor from its own head.

Use the selection schema `ptlc-rc3-v1a-followup-create-submission-selection-v1`
with the same digest-bound references as the first pair. The runner
compares each signed successor with the current predecessor reported
by both roles. Use a fresh private journal for the new pair, retaining
the previous pair's journal and all of its outcomes.

The follow-up pair extended account heads at heights 2 and 3. Both
roles placed the new Creates in momentum 183 and their contract receives
in momentum 184. The archive reader checked 56 signed successors from
the prior selected momentum 128 and reproduced both placements for
each leg. The native adaptor fixture prepared fresh entry-bound terms
and the short completion for this pair.
[Follow-up funding evidence](../evidence/rc3-v1a-followup-funding.json).

### Admit the short send from a signed historical view

Stage the [short admission overlay](v1a_short_admission.rs.txt) as a
local binary under `src/bin` in a managed copy of this engine. It takes
a digest-bound input plan and a new private journal directory. The plan
selects the funded fixture genesis, the native adaptor terms, the full
economic agreement, two original momentum exchanges, the exact short
account exchange and its replayed archive receipt. The overlay verifies
the producer keys against the selected genesis, authenticates and places
the account send in each signed view, and checks its timestamp against
the strict short expiry. It then records the short original through the
recovery journal and reopens the exact checkpoint to verify the retained
long completion.

The follow-up short send was included at momentum 241, 1,520 seconds
before short expiry. The prefix through 241 excludes the contract
receive and supports a 60-second long confirmation budget. The later
prefix through 242 records a successful short contract receive. The
native timing receipt replayed against 114 signed successors with two
local sources. The exact-expiry control refused admission before a
journal was created.
[Signed early recovery evidence](../evidence/rc3-v1a-signed-short-admission.json).

### Export committed patches from an RC3 database copy

Build the [patch exporter](rc3_patch_export.go.txt) inside the pinned
go-zenon RC3 checkout by staging it as
`cmd/ptlc-patch-export/main.go`. Pass a private copy of the momentum
LevelDB directory, the selection JSON file, and a new private output
directory in that order. Obtain the copy
from the isolated devnet and retain the original snapshot and signed
momentum archive separately.

The selection uses `schema: "ptlc-rc3-stored-momentum-patch-selection-v1"`,
the positive `chain_id`, an `anchor` with `height` and `hash`, and a
`window` of at most 64 consecutive successors. Each successor supplies
`height`, `hash`, and `changes_hash` from a producer-pinned momentum
archive. The exporter opens the copy read-only. It checks each stored
momentum against the selection and recomputes the committed patch hash
after removing the three frontier index records added by RC3 storage.
[Pinned RC3 storage writer](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/common/db/versioned_db.go#L712-L762).
[Pinned RC3 frontier records](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/common/db/store.go#L20-L49).

The output directory contains one committed patch per selected momentum.
Standard output gives the `height`, `hash`, `path`, and `sha256` pins.
Resolve those paths from the output directory before supplying the pins
to `entry_patch_window`. The engine checks the patches again against
the corresponding signed view. The exporter establishes byte agreement
with the caller's selections. Producer eligibility, canonicality,
and handoff authority require separate evidence.

Both isolated RC3 snapshots reproduced 105 committed patches. The
77 successors from the long Create acknowledgment at height 164 through
the short-send prefix at 241 include the exact long entry write at 184
and contain no operation on its companion key. That span exceeds the
single-window review limit. The original long Unlock acknowledges
momentum 303, which falls outside the early prefix.
[Committed patch evidence](../evidence/rc3-committed-momentum-patches.json).

### Collect from a retained RPC transcript

`ptlc-observe --collect` accepts a recorded transport in the existing
collection configuration. Set `policy.transport` to an object containing
`source_id` and `transcript`. The source must match `history.source_id`.
The transcript reference contains a `path` and its `sha256` digest.

The referenced JSON uses schema `ptlc-nom-observation-transcript-v1`
and contains the same `source_id` and an ordered `reads` array. Each
read has `request` and `reply` references with `path` and `sha256`.
Record the exact request bytes used by the collector. The opening
frontier comes first. Include the momentum page when the tip is above the
anchor. Include the selected by-hash account reads in collection order,
then the closing frontier.

The collector verifies the file digests, exact request order, producer
signatures, and account evidence through the normal collection path.
An incomplete or extra read prevents advancing the view or capture
manifest. Valid account exchanges read before a later refusal can remain
in the RPC archive. The result binds the transcript digest and grants no
action permission. A recorded observation is evidence for its selected
frontier. A live handoff still requires current view and timing checks.

### Replay the two RC3 pending-receive views

Two isolated swaps funded the long leg before submitting the short
Create. Each run retained the signed view through the short Unlock send
while its contract receive was pending. The selected windows contain 6
and 14 committed patches. In both runs the retained long original
acknowledges a momentum in that window, before the short send.

Replaying the original views passed the standard preflight, including
the exact long Create write and its plain RC3 reclaim policy. Both
short contract receives succeeded in the following momentum. In the
second run, both nodes found the original long Create after its RPC
reply timed out. The driver continued with that confirmed block.

These two runs qualify preflight over retained devnet views. Their
preflight receipts grant no action permission.
[Pending-receive evidence](../evidence/rc3-v1a-pending-receive-preflight.json).

### Record the selected handoff while the short receive is pending

A later isolated run retained the two funding exchanges for each leg
from each role before the short Unlock was submitted. The collector
verified the primary role's original funding exchanges against the
selected signed view. The archive reader verified the matching signed
momentum pages from both roles. The long original acknowledged momentum
3808, and the verified short send was included at 3809. Six committed
patches linked the long entry to that prefix.

Both roles reported the same tip and a pending short contract receive
immediately before and after the native journal write. The journal
reopened at `OUTCOME_UNKNOWN` with the exact recorded selection. The
native archive reader separately verified the linked short receive's
successful execution at momentum 3810.

The run exercised local journal recording. Its long broadcast count
was zero, and application and core qualification remain `NO_GO`.
[Live early handoff evidence](../evidence/rc3-v1a-live-early-handoff-record.json).

### Record the long handoff and credit both recipients

The same overlay accepts `--record-fixture-handoff PLAN JOURNAL HISTORY`.
It checks the existing admission checkpoint against a replayed timing
receipt, verifies signed pages from that receipt to two fresh live views,
and checks the remaining long confirmation window. The timing receipt
can end at the short send without a contract receive. An included
receive error requires a separate decision. The overlay records the
exact long original and reopens the journal at `OUTCOME_UNKNOWN` before
the controller discloses the selected block. A stale live view fails
before the journal advances.

The funded fixture used the receipt through momentum 241 for the long
handoff. It recorded the handoff at live momentum 353. The long send was
confirmed at 357 and its contract receive at 358. The short contract
receive occurred at 242. The receive boundary fixtures below exercised
a longer delay.

Use `Operation: "receive-payout"` and the selected contract send as
`Payout` in the native action plan to prepare each recipient's explicit
account receive. The overlay checks the payout hash and fixture asset and
binds the recipient, predecessor and source payout. The two explicit
receives were confirmed at momentum 388. Both roles reported the 1 ZNN
and 1 QSR credits in the intended recipients' liquid balances.
[Live v1a settlement evidence](../evidence/rc3-v1a-live-settlement.json).

The momentum archive reader accepts a `fixed_recipient_settlement`
selection. Use the complete `agreement`, the existing `journal` directory
and its exact final `journal_checkpoint`. Supply `short` and `long`, each
with digest-bound `create`, `create_receive`, `unlock_receive` and
`recipient_receive` captures. These use the same object and by-hash
exchange forms as [historical short handoff review](../NOM_EARLY_HANDOFF_REVIEW.md#replay-a-historical-short-handoff).

Select `earlier` after both contract payouts and before either recipient
receive. Select `end` after both credits. The reader checks each signed
Create, its acceptance, the retained Unlock and its confirming momentum,
the committed payout and the exact recipient receive in both prefixes.
The receipt links the two credit transitions to the same read-only
journal checkpoint and grants no action permission.

The native replay verified 260 signed successors in each local view.
At momentum 387 both payouts were confirmed and both signed recipient
receives were outside the prefix. At momentum 388 the same branch contained
both receives and confirmed the 1 QSR and 1 ZNN credits to the agreed
recipients. An earlier journal checkpoint was refused. The replay used
the original signed account exchanges and later historical lookups for
the momentum pages and the long contract receives.
[Native v1a settlement replay](../evidence/rc3-v1a-fixed-recipient-settlement-replay.json).

### Verify settlement after an early long submission

A fresh isolated RC3 pair recorded the exact long Unlock at
`OUTCOME_UNKNOWN` before submitting it once. Both local roles observed
the short receive pending immediately before and after the long
submission's RPC acceptance. The short send was included at momentum
3870 and the long send at 3871. Both contract receives succeeded at 3872.

The explicit recipient receives were confirmed at momentum 3899. Both
roles observed one ZNN credited for the long leg and one QSR for the short
leg. Native replay verified 34 signed successors per role and linked the
two credits to the same recorded handoff. Each replay also placed both
signed recipient receives outside the earlier payout prefix.

This result covers the fixed-recipient synthetic fixture on the isolated
chain. Application and core qualification remain `NO_GO`.
[Early v1a settlement evidence](../evidence/rc3-v1a-early-settlement.json).

### Restart handoff review after the publication client is killed

A fresh synthetic v1a pair recorded the exact long Unlock and synced the
publication intent before sending it once. The supervisor observed the
successful JSON-RPC reply and killed the publication client before it
could retain the reply. A fresh process matched the saved request to the
same journal selection and reported an unknown RPC outcome.

The two isolated roles supplied the signed extension of the reviewed
tip. The native reader independently placed the long Unlock at momentum
5045 and its successful contract receive at 5046. It matched the request
and journal checkpoint used by the fresh process. The original journal
and request kept their bytes throughout read-only reconciliation.
[Live publication interruption evidence](../evidence/rc3-v1a-live-publication-interruption.json).

### Restart the native signer before delivery of an archived action

The [signing delivery overlay](v1a_signing_delivery_test.go.txt) uses the
archived synthetic long Unlock plan from the live interruption run.
The native signer verifies the account signature and signals readiness
with the block and serialized original digests. The supervisor kills
that process before releasing delivery. A fresh signer given the same
plan returns the archived original byte for byte. An expired plan is
refused before the readiness signal, and the standard action fixture
returns the same original.

Stage the overlay with the RC3 genesis, Create and action overlays.
Set `PTLC_V1A_SIGNING_DELIVERY_PLAN` to the retained private plan and
run `TestPtlcV1aArchivedSigningDelivery` from a compiled Go test binary.
Wait for `PTLC_SIGNED_READY` in both processes. Stop the first process
at that boundary and send the byte `d` to the second process on standard
input to obtain `PTLC_SIGNED_ORIGINAL`. Compare the delivered bytes with
the digest in the archived journal selection. The scope is local account
signing and delivery of synthetic fixture bytes.
[Native signing delivery evidence](../evidence/rc3-v1a-signing-delivery-interruption.json).

### Restart short witness discovery after a read interruption

The scanner retrieved the short Create and the original short Unlock
from a running isolated RC3 node through a read-only relay. Two RC3 roles
returned the historical confirmation at momentum 3870. The native
handoff settlement check bound the same Unlock to its signed archive.

Truncating the second RPC reply left one complete response in a sealed
incomplete attempt. Killing the scanner after its second request left
one synced response in an unsealed attempt. Both attempts refused replay
as a complete scan and reuse of their identifiers.

A fresh attempt retrieved both responses and verified the same public
short witness. Replay after shutting down the relay produced identical
scan report bytes. The strict journal match check refused the new RPC
receipt because its digest differed from the recorded charge. The
original journal and the local view log remained byte-identical.
[Live RC3 scan interruption evidence](../evidence/rc3-v1a-short-scan-interruption.json).

### Roll back and restore a recorded NoM branch

The [RC3 branch-copy test](rc3_branch_copy_test.go.txt) ran the pinned
chain bridge against a separate copy of the retained momentum database.
Both the ledger and the regenerated cache began at momentum 3870 with
the exact short Unlock present. Rolling back to momentum 3869 removed
that account block. Restoring the captured branch returned both
frontiers to 3870 and restored the same account block and stored patch.

The native reader verified the original signed archive receipt and
placed the same Unlock outside the earlier prefix and inside the
restored prefix. The original snapshot and recovery journal retained
their bytes, and the long-original review reproduced the same report.
This exercises the RC3 chain and cache methods on a database copy.
[Database branch-copy verification](../evidence/rc3-v1a-database-branch-copy.json).

Stage the test as `protocol/ptlc_snapshot_restore_qualification_test.go`
in a managed copy of the pinned RC3 source. Set
`PTLC_RC3_BRANCH_COPY_PLAN` to the private plan file. The plan selects
the independent `ledger` copy, a fresh `cache` directory, the isolated
`genesis`, the `chain_id`, the signed `start` and `parent` momentum
identifiers, and the exact `short_hash`. Run
`go test -mod=readonly -run '^TestRecordedPtlcShortSurvivesDatabaseRollbackAndRestore$' ./protocol`
with the locked Go inputs.

### Select and restore a valid PTLC branch over loopback libp2p

The [loopback branch test](rc3_loopback_branch_test.go.txt) runs the RC3
protocol manager and libp2p transport against valid signed branches from
the synthetic test genesis. Each connection is confined to loopback.
The branches share a funded fixed-recipient BIP340 entry through
momentum 22. The initial branch includes the Unlock at 23 and reaches
24. The competing branch reaches 25, displaces the Unlock confirmation
and restores the entry. The original branch's extension to 26 restores
the exact confirmation at 23. The ledger and derived cache agree at
each selected frontier.

Stage the overlay as `vm/embedded/tests/ptlc_loopback_branch_test.go`
in a managed copy of the pinned RC3 source. Run the exact test with the
locked Go modules.

```sh
go test -mod=readonly -run '^TestPtlcValidBranchesConvergeOverLoopbackPeers$' ./vm/embedded/tests
```

[Loopback peer branch evidence](../evidence/rc3-loopback-peer-branch-selection.json).

### Replay a v1a archive from a new directory

Keep the signed captures, journal, continuation manifests and top-level
configuration in one private archive layout. Set every input path relative
to the archive root, including the paths inside continuation manifests.
Hash the exact manifest bytes after setting those paths. Preserve the
manifest and receipt bytes when materializing the archive at a new root.

Run the reader from that root with the corresponding configuration and
receipt.

```sh
ptlc-review --verify-nom-momentum-archive-receipt config-observer.json receipt-observer.json
```

For a legacy selection with absolute paths, retain the original receipt
and configuration. Changing paths inside a continuation manifest changes
its digest. Verify the raw input digests at the new locations, issue a
receipt for the new layout, and account for the changed manifest digests
when comparing reports. The review's `action_permission` is `none`.

### Observe the live v1a receive boundaries

Two distinct fixed-recipient BIP340 pairs ran on the isolated RC3 devnet.
The delayed case confirmed the short Unlock before its deadline. Its
contract receive kept the send-confirming acknowledgment, executed after
the long deadline and produced a 1 QSR payout for the fixed recipient.

The rejection case confirmed a short Unlock after the short deadline.
The contract receive recorded a method error, emitted zero payouts and
left the expired entry in storage. The selected evidence records the
execution status and placement. Replay of the original contract state
identified the method error as `ErrExpired`.

The two local roles supplied the original exchanges and signed momentum
windows for each case. Native replay verified the producer signatures.
The placement checks matched the send and receive hashes to those windows.
These cases qualify the contract receive boundary on the isolated
chain. [Live v1a receive evidence](../evidence/rc3-v1a-live-receive-boundaries.json).

The native archive reader verified twelve receipts across the two local
roles. For each case and role it authenticated both signed Create blocks
and classified the linked contract receive for the short Unlock. Both
roles reported `success` for the delayed receive and `method_error` for
the expired send. A later historical lookup supplied each full receive
response. The committed fields and ordered descendant IDs matched the
receive nested in the original Unlock capture.

The receipts cover signed placement, committed execution status and
timing. The original observations supply the payout and entry-state
results. The receipts grant no action permission. The original captures
use direct BIP340 signatures. Independent review remains open.
[Native v1a receive replay](../evidence/rc3-v1a-native-account-receive-replay.json).

### Exercise both boundaries with one adaptor transcript

The [synthetic transcript](rc3_v1a_adaptor_receive.json) binds two
fixed-recipient Create blocks on the RC3 test chain to one adaptor point.
The [Rust test](../tests/rc3_v1a_adaptor_receive.rs) extracts the witness
from the short Unlock and recovers the exact long completion used by the
[RC3 test](rc3_v1a_adaptor_receive_test.go.txt).

In the delayed case the RC3 test producer confirms both user sends before
their respective expiries while holding the contract receives. It
releases the receives after the long expiry and checks both committed
payouts against the exact sends and their confirming momentums. The
expired case uses the same short completion after the short deadline.
The test checks `ErrExpired`, zero payouts and both funded entries.

The workflow stages this overlay as a test in RC3's `zenon/mock`
package. It reads the transcript via
`PTLC_V1A_ADAPTOR_RECEIVE_FIXTURE`. A live Docker devnet run through the
journal handoff with this transcript and independent review remain open.
[Native adaptor receive evidence](../evidence/rc3-v1a-adaptor-receive-boundaries.json).

### Replay the contract receives from the retained RC3 ledger

The [VM replay overlay](rc3_recorded_receive_test.go.txt) opens independent
copies of the retained ledger. For each case it selects the signed
send-confirming momentum and rebuilds the cache up to that frontier.
It runs RC3's unsigned contract receive path and compares the block
hash, state changes hash, status data and ordered descendants with the
next original committed momentum. The delayed replay reproduced the
fixed recipient's payout. The rejected replay returned `ErrExpired`
with zero payouts and the entry still present in the committed state.
[RC3 VM replay evidence](../evidence/rc3-v1a-receive-vm-replay.json).

Stage the overlay as `vm/ptlc_recorded_receive_replay_test.go` in a
managed copy of the pinned RC3 source. Set
`PTLC_RC3_RECORDED_RECEIVE_PLAN` to a private JSON plan containing
`chain_id`, `genesis`, `snapshot_tip` and both `cases`. Each case binds
an independent ledger copy, an empty derived cache and the send and
receive identifiers in the original evidence. Use the locked Go inputs.

```sh
go test -mod=readonly -run '^TestRecordedPtlcReceivesReplayInRC3$' ./vm
```

## Bitcoin regtest funding for v1b

The v1b fixture uses Bitcoin Core 30.5 for ARM64 macOS. The local runner
verified the release digest against the signed checksum manifest and
verified the executable signatures. It started a fresh, wallet-disabled
regtest with a loopback RPC listener, networking disabled and zero peers.

A walletless fixture spend funded output zero with 1,000,000 satoshis at
height 102. Its script matches the BIP341 NUMS two-leaf commitment with
refund lock height 144. After reloading the exact retained blocks in a
second regtest, Bitcoin Core reproduced and verified the Merkle block.
The native reader replayed the capture, verified proof of work and
matched the funded output to the v1b terms. The v1b claim, refund and
paired NoM leg have separate acceptance checks.
[Regtest funding evidence](../evidence/bitcoin-v1b-local-regtest-funding.json).

### Exercise v1b settlement and the independent refund branch

The [NoM Type-2 overlay](v1b_nom_actions_test.go.txt) uses the same funded
RC3 genesis and two synthetic accounts. `TestPtlcV1bPreparedNomActions`
checks the full compressed point, the fixed recipient, canonical scalar
encoding and strict Unlock expiry. Optional digest-bound plans selected
with `PTLC_V1B_NOM_CREATE_PLAN` and `PTLC_V1B_NOM_UNLOCK_PLAN` emit the
exact signed block and its native serialization.

The NoM-first run matched the Bitcoin pre-signature and the account-signed
NoM Create to one adaptor point. Two NoM roles verified the Type-2 Unlock
send at momentum 583, its successful contract receive at 584, and the
recipient's 1 QSR credit at 642. The [Bitcoin spend overlay](v1b_regtest_spends.rs.txt)
recovered the identical claim from the authenticated NoM disclosure.
Bitcoin Core included the claim at height 104, and the native reader
verified the witness and its adaptor completion through height 105.

A combined native receipt checked the original Bitcoin claim and the
NoM recipient receive for the same point-lock terms. Two corroborated NoM
archive pages covered 115 signed successors from the Create acknowledgment
through momentum 643. The original Bitcoin archive ended at height 105.
Each selected outcome met a minimum of one successor. Omitting the NoM
recipient receive left the paired condition unmet even with zero minima.
[Combined archived v1b settlement](../evidence/bitcoin-v1b-archived-settlement.json).

The current reader reproduced the joint verdict in both roles and verified
each new receipt. Later read-only queries to the same isolated chain
supplied the bridge page and the successor of the recipient credit. The
retained signed pages and Bitcoin archive supplied the rest of the replay.
The missing-credit control kept the joint condition unmet.
[Current joint replay evidence](../evidence/bitcoin-v1b-current-engine-joint-replay.json).

A separate regtest branch restored the same funding prefix. It refused
the refund with next block height 144, accepted it with next height 145,
and confirmed the refund in block 145. Native replay checked the exact
Bitcoin refund witness and its inclusion clock.
[Local v1b settlement and refund evidence](../evidence/bitcoin-v1b-local-settlement.json).

### Verify v1b receipts from a fresh archive directory

Retain the Bitcoin observation, the NoM archive manifests and each input
they reference at their original relative paths. Keep the role-specific
proof configurations and issued receipts in the archive root. From a
fresh copy of that root, verify each receipt with its matching proof.

```sh
ptlc-review --verify-bitcoin-receipt proof-observer.json receipt-observer.json
ptlc-review --verify-bitcoin-receipt proof-rpc.json receipt-rpc.json
```

The reader verified both receipts from the new directory and reissued
them byte for byte. Each proof rejected the other role's receipt with
`receipt_mismatch`. Removing the recipient credit left the joint condition
unmet. The original observations and archive package remain in private
evidence storage.
[Relocated joint receipt evidence](../evidence/bitcoin-v1b-joint-receipt-relocation.json).

### Prepare a distinct v1b paired refund fixture

The settlement Create uses a point whose witness was disclosed on NoM.
Select the separate refund fixture point for a new pair. Restore the
original Bitcoin archive through height 101 in a separate walletless
regtest. The Bitcoin spend overlay accepts `--prepare-refund-funding`
after the original funding file, txid and file digest. It verifies the
walletless input and the two-leaf output, then prepares a distinct txid
with the same input and outputs. Verify the selected input is unspent
in the restored branch, check mempool acceptance, and retain a durable
intent before submitting the exact transaction there.

For the [retained fixture](../evidence/bitcoin-v1b-local-regtest-funding.json),
the candidate txid is `8ffe6d2bf075f2323e2a20b73f6972a59da7be3c7e4e4ae66a0314732d188923`.
Its raw SHA-256 is `49bf578ba7b0b7de53d323dbab98357f86ffac324750ddcd247f292692ff038a`.
The new sequence keeps the relative locktime disable bit set, and the
transaction locktime stays zero. [BIP 68](https://bips.dev/68/).

Once the new funding output is confirmed, the Bitcoin
spend overlay accepts `--refund-fixture` after the funding file, txid and
file digest. It verifies the selected output, emits a pre-signature for
the refund fixture point, and prepares the Bitcoin refund. Its `claim`
field is null. The NoM Create plan accepts the same refund fixture point.

`TestPtlcV1bPreparedNomReclaim` exercises the creator's ordinary Reclaim
for that separate Type-2 entry. `PTLC_V1B_NOM_RECLAIM_PLAN` selects a
bounded plan with the funded entry, current creator account head,
acknowledged momentum and exact quoted calldata. Before releasing a
prepared Reclaim, the caller must verify entry membership and expiry in
the selected NoM view, verify the absence of a reclaim lock, and record a
durable unknown outcome for the exact original. A selected payout and
its creator account receive are separate confirmation checks.

`PTLC_V1B_NOM_REFUND_CREDIT_PLAN` selects the next step after the Reclaim
contract receive is verified in the signed view. Supply its exact
`ReclaimHash` and `ContractReceive` alongside Bob's current account head
and receive quote. The preparation test checks the successful contract
status and the committed 1 QSR payout to Bob, then emits a UserReceive
referencing that payout. Confirm the UserReceive in a later signed view
to establish the liquid credit.

The paired run confirmed the distinct Bitcoin funding at height 102
before the Type-2 NoM Create. NoM accepted the Reclaim after expiry,
executed its contract receive at momentum 1231 and credited 1 QSR to the
creator at momentum 1247. Bitcoin Core refused the refund when the next
block height was 144, accepted it for height 145 and confirmed a
999,000-satoshi output. Native replay verified the same selected pair
from the original Bitcoin block archive and each of two signed NoM
views. Each proof had one Bitcoin refund successor and nine NoM credit
successors. [Local paired refund evidence](../evidence/bitcoin-v1b-paired-refund-local.json).

The archive reader replayed the same paired refund using two linked signed
NoM pages from each role. Each page matched the corresponding momentums
in the original retained window. The new receipts bind the same Bitcoin
refund and the same NoM funder receive at momentum 1247 through tip 1256.
The original history-based report bytes still match. Omitting the funder
receive leaves the NoM side unestablished even at a zero successor minimum.
[Paired refund archive replay](../evidence/bitcoin-v1b-paired-refund-archive-replay.json).

The unified outcome reader verified the original claim and refund receipts
before classifying the two distinct swaps from both archive sources.
Comparison retained the Bitcoin placements across both sources. NoM
placement and paired depth comparisons required the same selected NoM
archive. Removing the NoM credit left a Bitcoin-only placement in
each swap. [Archived outcome replay](../evidence/bitcoin-v1b-archived-outcomes.json).

### Recover the paired Bitcoin refund after an interrupted publication

A fresh wallet-disabled Bitcoin Core 30.5 regtest restored the original
paired refund branch through height 144. The node ran with P2P inactive
and zero peers. The fixture verified the unspent funding output, checked
mempool acceptance and synced an `OUTCOME_UNKNOWN` intent for the exact
archived refund before issuing one `sendrawtransaction` call.

The supervisor received the success response and sent `SIGKILL` while
the publication client was blocked before writing its own reply. The
supervisor then retained the response. A new read confirmed the exact
refund bytes in the mempool. Importing the
original blocks at heights 145 and 146 produced the original confirmation
and one successor. The node verified the transaction's Merkle proof and
the 999,000-satoshi refund output. No rebroadcast was needed.

The NoM creator's credit at momentum 1247 comes from the two original
signed views. The interruption concerns the Bitcoin test client. The
original archive, intent, supervisor reply and runtime streams remain
in private evidence custody.
[Paired refund publication evidence](../evidence/bitcoin-v1b-refund-publication-interruption.json).

### Recover the NoM refund after signing and publication interruptions

A fresh synthetic Type-2 entry in the isolated RC3 devnet funded 1 QSR
and used the paired refund fixture's public point. After expiry, the
supervisor interrupted the native Reclaim signer after it verified the
signature and before it delivered the signed block. The restarted signer
delivered the exact bytes identified before the interruption. The same
check passed for the creator's later account receive.

Each publisher synced its exact request and an `OUTCOME_UNKNOWN` intent
before its single submission. Each was stopped after the supervisor saw
the node's acceptance and before the publisher retained the reply. The
Reclaim confirmed at momentum 5487, its contract receive issued the
refund at 5488, and the creator's account receive confirmed at 5489.

The first readback stopped at the creator receive's RPC representation
of empty calldata. A separate read-only process compared the decoded
empty bytes and the committed fields. It verified the same signed
Reclaim and successful contract receive from both local roles, matched
the exact creator receive in the signed momentum and checked the
restored liquid balance. Reconciliation sent zero publication requests.
The original failure, private requests, replies and signed windows were
retained.
[NoM refund interruption evidence](../evidence/rc3-v1b-nom-refund-publication-interruption.json).

Stage the [signing delivery overlay](v1b_nom_signing_delivery_test.go.txt)
with the RC3 genesis and action overlays. For a private synthetic plan,
set `PTLC_V1B_NOM_REFUND_SIGNING_PLAN` and select `reclaim` or
`refund-credit` with `PTLC_V1B_NOM_REFUND_SIGNING_ACTION`. Run
`TestPtlcV1bNomRefundSigningDelivery` in the compiled Go test binary.
The supervisor observes `PTLC_V1B_SIGNED_READY` before allowing delivery.

### Track the NoM refund across loopback branch changes

Four RC3 mock ledgers shared an expired 1 QSR Type-2 entry at momentum
24. The fixture used the public point from the paired refund. The actual
libp2p chain bridge selected three successive longer branches on loopback.
The original branch confirmed the Reclaim at 25, the contract receive and
payout at 26, and the creator's account receive at 27.

On the branch at 29, the contract payout stayed confirmed and returned
to the creator's pending receives. The account credit disappeared. On the
branch at 30, the Reclaim and payout also disappeared and the expired entry
and escrow returned. The branch at 31 restored those exact blocks and one
creator credit. The fixed recipient's QSR balance matched at every frontier.
[NoM refund branch evidence](../evidence/rc3-v1b-nom-refund-branch-selection.json).

Stage both loopback test overlays as Go test files in `vm/embedded/tests`
of the pinned RC3 checkout. The RC3 CI profile selects both tests.

```sh
go test -mod=readonly -count=1 \
  -run '^TestPtlc(ValidBranchesConvergeOverLoopbackPeers|V1bRefundFollowsLoopbackBranchSelection)$' ./vm/embedded/tests
```

### Restore the recorded paired refund on RC3 ledger copies

Two independent copies of the original RC3 momentum database were
trimmed to the paired refund tip at 1256 before rebuilding their caches.
The selected Reclaim, contract payout and account credit were the exact
recorded blocks at 1230, 1231 and 1247.

Rolling back to 1246 removed the liquid credit and left the original
payout pending. Rolling back to 1229 removed Reclaim and restored the
expired entry and 1 QSR escrow. Restoring the retained signed branch and
its stored state patches reproduced the original ledger, cache and credit
patch digest.

A separate loopback peer caught up from 1246 to 1256 and restored the
same credit. The original full peer attempt starting at 1229 timed out
after 25 seconds at momentum 1230. A follow-up test used a 60-second
limit and recorded the frontier at the previous cutoff. The receiving
peer was again at 1230 after 25 seconds and reached the exact signed
1256 tip after 38.481 seconds. The historical refund entry, account
credit, balance and cache matched the original state. The credit-only
replay also passed. The timeout and the successful replay have separate
evidence records.
[Complete recorded refund peer replay](../evidence/rc3-v1b-recorded-paired-refund-peer-replay.json).

The native paired reader authenticated the signed NoM prefixes from
both original roles and held the Bitcoin refund proof fixed. Before
Reclaim or before the creator receive, the refund condition held only
on Bitcoin. At the restored tip it held on both sides. The prefix
envelopes were derived from the original signed replies.
[Recorded paired refund restore evidence](../evidence/rc3-v1b-recorded-paired-refund-restore.json).

Stage the [recorded refund overlay](rc3_recorded_v1b_refund_test.go.txt)
and the branch-copy helper in `protocol` of the pinned RC3 checkout.
Set `PTLC_RC3_PAIRED_REFUND_COPY_PLAN` to the selected genesis, signed
frontiers, block identifiers and separate local ledger and cache paths.
Run `TestRecordedV1bRefundRestoration` with locked Go inputs.

### Replay a competing Bitcoin branch

A fresh Bitcoin Core 30.5 regtest restored the retained 105-block claim
chain. The node ran with the wallet disabled, P2P inactive and zero peers.
The reader paired the Bitcoin claim with the retained RC3 recipient
credit. The selected Bitcoin funding output was spent.

The runner invalidated the claim block at height 104 and mined a competing
coinbase-only block from height 103. The funding output became visible in
the confirmed UTXO set. The reader reported `nom_placement_only` and
kept the first checked Bitcoin witness in the evidence history. Reconsidering
the claim block restored the original tip and the exact claim placement.

Each transition retained the same NoM archive. Both journal appends
accepted an exact retry without adding a duplicate checkpoint. After the
regtest stopped, the history receipt replayed all three proofs and both
comparisons from the retained captures. No new wallet signing or transaction
broadcast was used.
[Competing branch evidence](../evidence/bitcoin-v1b-regtest-competing-branch.json).

### Interrupt the regtest evidence journal

The append process was killed at three points during each branch
transition. The first point followed receipt retention, before the first
new log byte. The second left 17 bytes of the new record. The third
followed the complete record sync, before acknowledgement. Bitcoin Core
remained active with the selected tip throughout each set of interruptions.

An exact retry finished the first case and recognized the recorded
transition in the third. The partial record required a recovered copy
from the verified prefix. The interrupted log remained intact. After
Bitcoin Core stopped, all six recovered histories reproduced the
uninterrupted receipt bytes for their respective branch transitions.
The first Bitcoin witness survived in history when its placement was
absent at the head. The later transition verified the restored claim.
[Live regtest interruption evidence](../evidence/bitcoin-v1b-regtest-history-interruptions.json).

The test accepts a private fixture directory via
`PTLC_BITCOIN_HISTORY_RECEIPT_FIXTURE`. Supply verified proof receipts
as `previous.bproof` and `next.bproof`, and their verified comparison
receipt as `comparison.bcmp`. Run the exact test
`bitcoin::evidence_history::tests::bitcoin_evidence_history_recovers_after_actual_process_death`.
It creates a separate history for each interruption boundary. The
production reader then replays those histories from the original proof
inputs. The NoM branch check above uses synthetic RC3 ledgers over
loopback. The isolated devnet run above exercises NoM signing and
submission interruptions on a fresh Type-2 entry. The recorded paired
refund has separate rollback, patch restoration and full peer replay
checks. A competing branch on the paired devnet remains open.

## Plan a longer capture

`plan_archive_capture.py` divides an independently selected interval
into at most 16 pages of at most 64 successors each. It checks the
same staged container, genesis and configuration as the capture
command. It samples each boundary twice and emits the selected
anchor, page end and exact RPC request digest for each page.

```sh
python3 -B devnet/plan_archive_capture.py --plan "$CANDIDATE_PLAN" \
  --staged "$STAGED_IDENTITIES" --socket "$DOCKER_SOCKET" --role rpc \
  --anchor-height "$ANCHOR_HEIGHT" --anchor-hash "$ANCHOR_HASH" \
  --end-height "$END_HEIGHT" --end-hash "$END_HASH" --first-request-id "$REQUEST_ID"
```

To capture the signed history of a running observation, use the selected
height-1 genesis anchor and replace the manual end options with
`--observation "$OBSERVATION" --observation-sha256 "$OBSERVATION_SHA256"`.
The planner selects the highest of the five reported frontiers, checks
every reported hash twice against the selected capture role, and records
the observation digest in the plan. The same observation can select
the interval on a second role with a separate request ID range. An
unstable sample or a different hash for the same observed height
prevents planning. Supply that same observation separately to the
signed archive review to verify its membership and reported status.
[Offline observation planning qualification](../evidence/rc3-observation-archive-capture-plan.json).

Retain the plan in the approved task store. To capture a page, use its
one-based position and supply the plan's retained digest. The capture
rechecks the source and both page anchors.

```sh
python3 -B devnet/capture_candidate_page.py --plan "$CANDIDATE_PLAN" \
  --staged "$STAGED_IDENTITIES" --socket "$DOCKER_SOCKET" --role rpc \
  --capture-plan "$ARCHIVE_CAPTURE_PLAN" --capture-plan-sha256 "$CAPTURE_PLAN_SHA256" --page 1
```

The plan and capture supply inputs to the signed archive reader.
Producer signatures and sequence membership are checked by that reader.
[Stock boundary sampling and planned-capture qualification](../evidence/rc3-archive-capture-plan.json).

## Prepare a page manifest from the original capture

Use `prepare_archive_page.py PAGE_INPUT.json` to bind a captured
page to its plan and producer selection. The input uses schema
`ptlc-nom-archive-page-input-v1`. It supplies the one-based `page`
number and four objects with `path` and `sha256` fields.

| Object | Retained input |
| --- | --- |
| `capture_plan` | The plan containing the selected page |
| `request` | The exact JSON-RPC request bytes from the plan |
| `reply` | The original captured reply |
| `producers` | An independently selected producer record |

The producer record uses schema `ptlc-nom-archive-producer-pins-v1`.
It contains the planned `chain_id`, `source_id`, `anchor`, and `end`,
plus one `producers` entry per requested momentum. Each entry supplies
the `momentum` ID and the expected lowercase hexadecimal `public_key`.
The tool checks these keys against the returned records and computes
the Rust reader's producer selection digest. The reader checks the
momentum hashes, signatures and genesis producer declarations.
Retain the emitted page manifest in the approved task store.
[Five page manifests and native archive verification](../evidence/rc3-prepared-archive-page.json).

For a genesis-bound capture, supply a pinned `genesis_producers`
reference in place of `producers`. The preparer derives candidate
key pins from the captured records and records the chosen genesis
digest in the page manifest. Supply the same `genesis_producers`
reference to the archive review. Both preparation and native review
reject a different genesis selection. The native reader checks each
momentum signature and that each signing key maps to a producing
address declared in that genesis. Producer scheduling remains
outside this check.
[Native genesis binding on two retained RC3 roles](../evidence/rc3-genesis-bound-archive-pins.json).

For a second source, add `corroborating_capture` with its own
`capture_plan`, `page`, `request` and `reply`. Its source and RPC ID must
be distinct. Its chain, anchor, end and reported producer keys must
match the same selected page. The resulting manifest retains both
exchanges for the Rust reader to verify separately.
[Two retained exchanges on one page of the signed archive](../evidence/rc3-prepared-corroborating-capture.json).

A second pinned stock RC3 role returned matching signed records for all
five pages from the genesis anchor through momentum 300. The native
reader verified all 299 successors against the same selected producer
keys and retained the two exchange references for every page. Both
roles belong to the same isolated local devnet.
[Complete two-role stock archive qualification](../evidence/rc3-complete-corroborated-stock-archive.json).

Set `required_corroborating_source` in the review plan to require one
selected second source to cover every page. A missing exchange or a
different second source fails the review. After checking both signed
intervals on each page, the Rust report gives the verified page and
successor counts under `corroboration_coverage`.
[Required-coverage verification on the complete stock archive](../evidence/rc3-required-archive-corroboration.json).

## Prepare the archive review input

Use `prepare_archive_review.py REVIEW_PLAN.json` to assemble retained
pages for `ptlc-review --nom-momentum-archive`. The review plan uses
schema `ptlc-nom-archive-review-plan-v1` with independently selected
`chain_id`, `source_id`, `anchor`, `earlier` and `end` momentums, a
`headers` array and an ordered `pages` array. Each page reference
has `path` and `sha256` for an original
`ptlc-nom-momentum-page-v1` manifest. The first page uses that schema
as well. Supply `genesis_producers` or the optional historical
account and handoff inputs as described in the Rust review guide.

The preparer checks the page references, original RPC digests,
request scope and the exact momentum links and end hashes. It emits
the review config on stdout. Retain that output in the approved task
store. Relative paths are interpreted from the shared working
directory of both commands. The Rust reader checks momentum hashes,
producer signatures and the selected review conditions.
[Rust review input fields](../NOM_RECOVERY_DELTA_REVIEW.md#check-the-archived-placements-without-a-test-overlay).
[Preparation and native readback of five original pages](../evidence/rc3-prepared-archive-review.json).

### Reproduce a signed archive review

```sh
ptlc-review --nom-momentum-archive-receipt ARCHIVE_CONFIG.json
ptlc-review --verify-nom-momentum-archive-receipt ARCHIVE_CONFIG.json RECEIPT.json
```

Retain the first command's output and the selected archive inputs. The receipt
binds the report to its selected prefixes, original exchanges and optional
handoff timing and journal evidence. The verification command runs the archive
review again and checks the exact receipt bytes. A successful match reports the
receipt digest and `action_permission: "none"`. Keep the original preparation
plan and capture receipts alongside the native receipt to replay source and
exchange selection during preparation.

The native commands reproduced two retained stock RC3 reports byte for byte.
The first covers five pages and 299 signed successors corroborated by two
roles of one local devnet. The second covers an embedded-contract send and
its receive, using the original by-hash request and reply pairs. Receipt
verification passed for both archives.
[Retained RC3 receipt qualification](../evidence/rc3-retained-archive-receipt.json).

For an observation-driven two-role capture, supply
`candidate_capture_plans` with `primary` and `corroborating`
references, each containing `path` and `sha256`. Use the
observation-derived plans, the same pinned `candidate_observation`,
the genesis producer input, and the two selected source IDs in
`source_id` and `required_corroborating_source`. The preparer requires
different roles and request IDs, the same observation digest and
candidate configuration in both plans, and the exact planned request
for both exchanges on every page. These preparation fields do not
change the Rust review config.
[Paired candidate preparation and stock compatibility qualification](../evidence/rc3-candidate-archive-review-handoff.json).

## Capture an account block by hash

Use the same runner with an exact JSON-RPC
`ledger.getAccountBlockByHash` request containing one nonzero lowercase
block hash. Supply the anchor height from the signed archive with
`--account-anchor-height`. The runner checks the local role, image and
genesis, compares the selected anchor before and after the query, and
checks the reply ID and selected hash before emitting the original
reply. A null result fails the capture. Keep the request and reply in
the approved task store.

```sh
python3 -B devnet/capture_page.py --project ptlc-rc3-stock \
  --socket "$DOCKER_SOCKET" --role pillar \
  --image-id "$IMAGE_ID" --genesis-momentum "$GENESIS_MOMENTUM" \
  --account-anchor-height "$ANCHOR_HEIGHT" --anchor-hash "$ANCHOR_HASH" \
  --request "$ACCOUNT_REQUEST"
```

On the PTLC candidate the same option selects a by-hash account read.
Use the selected archive anchor for each capture, whether the request
names the short Unlock send or its contract receive. Each result has
its own original request and reply.

```sh
python3 -B devnet/capture_candidate_page.py --plan "$CANDIDATE_PLAN" \
  --staged "$STAGED_IDENTITIES" --socket "$DOCKER_SOCKET" --role rpc \
  --account-anchor-height "$ANCHOR_HEIGHT" --anchor-hash "$ANCHOR_HASH" \
  --request "$ACCOUNT_REQUEST"
```

The offline suite checks exact container routing and refusal on a
changed archive anchor. The created candidate refused the actual
account capture before RPC. Running candidate capture was simulated.
[Candidate account capture qualification](../evidence/rc3-candidate-account-capture.json).

For an observation-driven review, add `--account-archive-plan "$CAPTURE_PLAN"`
and `--account-archive-plan-sha256 "$CAPTURE_PLAN_SHA256"` to each account
read. Select the same role as the momentum capture plan and use its `end`
height and hash for `--account-anchor-height` and `--anchor-hash`. The capture
checks the plan digest, candidate selection and exact container source before
reading. It checks the selected momentum before and after the account RPC.
This also applies to PTLC contract account pages. Keep the original plan
alongside the retained exchanges. Signed placement is checked during archive
review.

Add `--emit-account-receipt` to retain the primary plan digest, source ID,
archive end, and both original exchange digests. The reply remains on stdout
and the receipt is one JSON line on stderr. Use both streams from the same
successful, complete capture. Supply `account_exchanges.capture_receipts` in
the archive review plan, with one `path` and `sha256` reference per selected
`send`, `contract_receive_page` and `contract_receive`. The preparer checks
every receipt against `candidate_capture_plans.primary` and the supplied
request and reply. The receipts carry no action permission.

With the request and reply digests retained, use the
[signed archive reader](../NOM_RECOVERY_DELTA_REVIEW.md#check-the-archived-placements-without-a-test-overlay)
to verify the account block's membership. In an archive review plan,
set `account_exchanges.send` and optionally
`account_exchanges.contract_receive`. Each object has a separately
selected `block_hash` and a `request` and `reply` with their original
`path` and `sha256` references. The preparer checks the digests and
exact RPC selections and emits the existing `signed_account_send`
config. The native reader checks the signature, archive placement,
send link and execution context. Use either the exchange refs or the
existing direct `signed_account_send` config in one review plan.
[Native readback from the retained stock RC3 account exchanges](../evidence/rc3-pinned-account-exchange-intake.json).

### Capture a PTLC contract account page

For discovery of a receive linked to the short Unlock, use a JSON-RPC
`ledger.getAccountBlocksByHeight` request with parameters
`["z1qxemdeddedxptlcxxxxxxxxxxxxxxxxx6lqady", first_height, count]`.
Select at most 16 blocks. Supply the independently selected predecessor
of the first block and the hash of the last block. The predecessor is
zero only when the account page starts at height 1.

```sh
python3 -B devnet/capture_candidate_page.py --plan "$CANDIDATE_PLAN" \
  --staged "$STAGED_IDENTITIES" --socket "$DOCKER_SOCKET" --role rpc \
  --account-anchor-height "$ANCHOR_HEIGHT" --anchor-hash "$ANCHOR_HASH" \
  --account-previous-hash "$ACCOUNT_PREDECESSOR" --end-hash "$ACCOUNT_END" \
  --request "$PTLC_ACCOUNT_PAGE_REQUEST"
```

The capture retains the original reply after checking the exact interval,
address, continuous account links, both account boundary hashes, and the
selected momentum anchor before and after the RPC. The page is discovery
evidence scoped to the selected account interval.
[Pinned RPC](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/rpc/api/ledger.go#L219-L255),
[pinned contract address](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/common/types/address.go#L81-L83).

### Review the short send before selecting a receive

Supply `account_exchanges.send` and set `account_exchanges.bind_short_handoff`
to `true` alongside `short_handoff`. When using capture receipts, supply the
receipt for `send`. The preparer pins the expected short send hash and leaves
`unlock_receive` null. The signed archive reader checks the short send
against the recovery journal and evaluates confirmation and timing in the
selected archive. A null receive records the evidence selected for this
review. Any later receive can be supplied for its own placement and execution
checks.

For the original short funding exchanges, also supply
`account_exchanges.short_create`, `account_exchanges.short_create_receive`
and `account_exchanges.short_create_receive_page`. Select the funding
receive with the same account page procedure below, using the Create hash
as `send_hash`. Supply the original request and reply pins and the capture
receipt for each of these three inputs. The preparer checks their binding
to the same primary capture plan and selected archive end as the Unlock
read, then sets `short_handoff.create` and `short_handoff.create_receive`
to the verified exchanges. The native reader checks the funding method,
terms, placement and execution against the signed prefix.

When capture receipts are selected, the prepared input carries the pinned
primary plan and the by-hash account receipt pins in
`account_capture_binding`. The native reader rechecks the plan against the
selected chain, source and archive boundaries. It compares each receipt
with the digests of the request and reply it just read. The native archive
receipt retains the plan and account capture receipt digests. The contract
account discovery page remains part of the preparer's verification.

### Select and verify the receive for a short Unlock

Use `prepare_ptlc_receive_request.py RECEIVE_SELECTION.json` to prepare the
exact by-hash read. The selection uses schema `ptlc-rc3-receive-request-input-v1`,
an independently selected `send_hash`, a distinct RPC `request_id`, and a `page`
object with `previous_hash`, `end_hash`, and pinned `request` and `reply`
objects. Each pinned object has a `path` and `sha256`.

The helper requires exactly one PTLC contract receive linked by `fromBlockHash`
to the selected send. Retain its request bytes and collect the by-hash reply
with `capture_candidate_page.py`. To include the discovery check in archive
preparation, supply the same page object as `account_exchanges.contract_receive_page`
alongside the pinned send and by-hash contract receive exchanges. Preparation
checks that both replies select the same receive and link it to the same send.
Set `account_exchanges.bind_short_handoff` to `true` alongside `short_handoff`
to carry the original by-hash receive into the timing review. When a receive
is selected, preparation requires the discovery page and refuses a conflicting
receive or send already set on the handoff. The signed archive reader also
checks that the selected send is the one retained in the recovery journal at
the requested checkpoint.
The signed archive reader verifies placement and execution using the original
by-hash reply and the selected signed momentum window.
[Contract receive fields](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/nom/account_block.go#L136-L163).

## Direct libp2p comparison

`--transport libp2p` selects the local comparison profile. It keeps the
same image, role identities and genesis. Its entrypoint selects the
RC3 libp2p backend and remaps the seed addresses onto a separate internal
bridge. The runner checks the exact generated config digest for every
running role. Use a fresh project name and a daemon where the comparison
subnet is available. Pass the same transport when observing the project.
The default transport uses the stock configuration.

```sh
python3 -B devnet/runner.py plan --project ptlc-rc3-local-libp2p \
  --transport libp2p
python3 -B devnet/runner.py start --project ptlc-rc3-local-libp2p \
  --transport libp2p --socket "$DOCKER_SOCKET" \
  --image-id "$IMAGE_ID" --genesis-momentum "$GENESIS_MOMENTUM"
```

Add `--sequential` to start one pillar, then both non-producing relays,
then the second and third pillar in separate steps. The first pillar
provides the height-2 checkpoint. Each step checks that every running
role reports that exact hash before starting the next group.

## Recorded local run

The Linux ARM64 CGO build used the pinned RC3 source archive and the module
checksums in its `go.sum`. The original controller reached the Go module
verification command after producing the node binary. Whole-graph
verification failed on missing offline metadata. The reconciliation
matched the 122 linked module archives and calculated the stock genesis
with the upstream helper. It retained the original controller failure.
[Node build and reconciliation](../evidence/rc3-linux-cgo-node-candidate.json).

The imported image returned `znnd version 0.0.11-rc3` in a foreground
version check. The stock project then reached `READ_ONLY_READY`. Each of
the five roles reported the independently selected genesis. Docker reported
an internal project network, and the container checks verified the local
image and zero host port bindings.
[Image import and version](../evidence/rc3-image-version.json).
[Read-only runtime evidence](../evidence/rc3-stock-local-smoke.json).

The follow-up found two separate peer groups. The three pillars reached
height 2 and reported only pillar peers. The RPC and observer roles still
reported height 1 and saw each other. Their local sync status reflected
their own connected peers. Full devnet advance remains unestablished.
[Read-only peer observation](../evidence/rc3-stock-peer-observation.json).

A fresh staged run on a separate local Docker daemon used the same image
and root filesystem layers as the stock run. The runner returned exit 1
when it observed different hashes at height 2. A later observation found
the same height-2 hash on all three pillars and confirmed that neither
relay had started. The original staged run remains a failure.
[Image transfer](../evidence/rc3-joined-image-transfer.json).
[Staged run](../evidence/rc3-staged-runtime.json).
[Staged follow-up](../evidence/rc3-staged-follow-up.json).

In a separate follow-up on that project, the RPC and observer started
after the pillars agreed and reached the pinned height-2 momentum.
The three pillar containers were preserved. At the next observation all
five roles still agreed on height 2. The pillars had reached 22 and both
relays remained at 2. A later observation found an exact common hash at
height 15. The pillars were at height 41 and the relays were at 15, so
the relays still lagged at that sample.
[Delayed relay startup](../evidence/rc3-delayed-relay-start.json).
[Initial progress observation](../evidence/rc3-relay-progress.json).
[Later progress observation](../evidence/rc3-relay-later-progress.json).

The first invocation of the new observation command failed because it
did not forward the selected Docker socket. After correcting the CLI
and adding a regression test, the command reported the same height-15
hash with the pillar frontiers at 52 and both relay frontiers at 15.
[Initial CLI result](../evidence/rc3-observe-command.json).
[Corrected CLI result](../evidence/rc3-observe-command-reconciled.json).

The stock non-producing `syncnode` joined the original project's internal
network after the three pillars agreed on a momentum. It reported the stock
genesis and stayed at height 1 within the observation window. Catch-up for
this role remains unestablished.
[Cold sync observation](../evidence/rc3-stock-cold-sync.json).

The first direct libp2p comparison stopped before node startup. The minimal
image provided the BusyBox `sed` applet but no standalone `sed` command.
The next run used the explicit applet and matched all five config digests
and the stock genesis. Its shared-momentum check timed out with
disagreement at height 2. A follow-up confirmed direct libp2p startup
for all five roles. Each relay reported all three pillars as peers.
All five frontiers were at height 2, with three different hashes at
that height.
[Original comparison attempt](../evidence/rc3-libp2p-readiness.json).
[Configured comparison attempt](../evidence/rc3-libp2p-configured-readiness.json).
[Read-only comparison follow-up](../evidence/rc3-libp2p-follow-up.json).

An independent local run started one pillar and pinned its height-2 hash
before starting the relays. Both relays matched the checkpoint. The
remaining pillars joined one at a time and each step verified the same
hash on every active role. The initial five-role observation reached
`CHECKPOINT_ONLY`. The follow-up through the runner CLI confirmed that
all five roles still shared that checkpoint and remained at height 2.
[Single-pillar bootstrap](../evidence/rc3-libp2p-single-pillar-bootstrap.json).
[Sequential joins](../evidence/rc3-libp2p-sequential-pillar-join.json).
[Sequential CLI observation](../evidence/rc3-libp2p-sequential-follow-up.json).

The pinned stock genesis omits the PTLC spork. This is a separate
prerequisite for a PTLC scenario on the devnet. In a later read-only
check all five sequential roles reported one exact hash at height 11.
Each role's complete spork inventory omitted PTLC. All three stock
pillars also reported PTLC absent in the height-266 sample.
[RC3 stock genesis](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/docker/devnet/genesis.json).
[RC3 PTLC spork ID](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/common/types/spork.go#L11-L12).
[Local PTLC state observation](../evidence/rc3-local-ptlc-state.json).

The libp2p profile reported `ABSENT` on all five roles at the same
frontier at height 347. The stock observation command timed out.
Its follow-up diagnostic found two roles below the selected checkpoint
height and different checkpoint hashes on the three pillars. All five
individual stock reads reported `ABSENT` at their respective frontiers.
The shared stock result therefore remains `UNRESOLVED`.
[Shared state and stock diagnostic](../evidence/rc3-local-shared-ptlc-state.json).

### Original signed momentum capture

The local pillar and RPC roles returned matching signed successors for
heights 12 through 36 after the previously recorded height-11 anchor. The
Rust archive reader verified the exact RPC request and reply, all 25
momentum hashes and signatures, and the end hash. The page contained
19 version-1 and six version-2 momentums. All 25 had empty account-block
content. The synthetic account header used for the membership check
returned `outside_selected_view` through both selected prefixes. The
pillar reply supplied the local comparison pins. The report keeps
canonicality and finality open.
[Original local archive qualification](../evidence/rc3-local-signed-momentum-archive.json).

### Original account send inclusion

The stock devnet later returned matching signed pages for heights 301
through 305 from two pillar roles. The reader authenticated one original
user send from the first momentum. Its signed acknowledgment matched the
selected height-300 anchor. The header was outside the prefix through
300 and included at 301 in the prefix ending at 305.

The first account capture command failed while importing the local
runner. The retry reused the two completed momentum replies. It retained
the original account request and reply, and the Rust verifier bound the
authenticated account object to the signed archive.
[Original account inclusion qualification](../evidence/rc3-local-signed-account-inclusion.json).

Five original read-only pages now link the stock genesis to the
height-300 anchor used by that account archive. The native reader
verified 299 successors using keys bound to the three genesis-declared
producers. The previously verified page from heights 301 through 305
extends the link through height 305. Two local pillar roles reported
the same height-300 hash.
Producer scheduling and finality remain open.
[Genesis-linked stock history](../evidence/rc3-genesis-linked-stock-history.json).

### Original contract receive context

The reader reused the signed page and account send above. A new read-only
query returned the paired type-5 receive from an embedded contract on the
stock local devnet. The reader checked its link to the signed send, the
recomputed receive hash and membership in the signed page. The receive
used momentum 301 as its execution context and was included at momentum
302. This capture covers an ordinary embedded-contract call. The later
[v1a receive boundary fixtures](#observe-the-live-v1a-receive-boundaries)
cover delayed success and expired-send rejection on the isolated RC3 devnet.
[Original receive qualification](../evidence/rc3-local-signed-contract-receive.json).

The status reader rechecked both original stock RC3 pairs. Each
receive committed success, and the signed momentum timestamps were
20 seconds apart. Changing the receive status while retaining the
selected hash and signed page caused the reader to refuse the capture.
A separate synthetic PTLC test exercises a confirmed method error.
[Status and signed timestamp qualification](../evidence/rc3-local-verified-receive-status.json).

Eleven additional archived account headers in the same height range
returned seven type-5 receives and four type-4 sends. The seven receive
replies all reported success. This bounded search found no original
method-error candidate for paired native verification.

The retained RC3 native Go test run records the delayed-receive regression
passing under the offline mock ledger. It confirms delayed execution
preserves the Unlock send's confirming momentum in that test.
[Retained native result](../evidence/rc3-retained-delayed-receive.json).
