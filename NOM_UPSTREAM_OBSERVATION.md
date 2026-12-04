# NoM upstream observation compatibility

The [paired native result](evidence/nom-paired-upstream-observation.json)
selects release candidate [`d44923b`](https://github.com/zenon-network/go-zenon/commit/d44923bb3407adb8fe7649d33e6b4e47af861cd7)
and development revision [`e4d3b59`](https://github.com/zenon-network/go-zenon/commit/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254).
Both pristine source archives reconstruct to their complete pinned Git
trees. Each offline run passed the same 13 top-level tests and 37 named
cases across five packages using Go 1.27.4 on macOS ARM64.

The selection covers committed account range reads, a missing momentum
inside a committed window, serialized account and momentum decoding,
PTLC message hashes, the pre-reclaim-lock ABI and reclaim-lock storage.
The independent unlock hash vectors are already present upstream.
[Merged vector contribution](https://github.com/zenon-network/go-zenon/pull/152).

## Fresh-account pool observation

The [synthetic test overlay](qualification/nom_pool_observation_test.go.txt)
uses an empty pool and a counted in-memory committed-state reader. Both
revisions return a non-nil empty list for a fresh address.

| Revision | Committed DB lookups | Account managers after the query |
| --- | ---: | ---: |
| Release candidate | 2 | 1 |
| Development | 0 | 0 |

This case tracks the pool bookkeeping behind the same empty response.
The [short witness reader](src/scan.rs) treats an empty response as an
observation limited to the supplied reply. Committed inclusion and
possible disclosure outside the observation window require their own evidence.
[Pinned development pool reader](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/chain/account_pool.go#L1218-L1256).

## Reproduction scope

Use the manifest's source and toolchain pins, a fresh Go build cache and
module cache for each revision, and an offline file proxy. Set
`GOWORK=off`, `GOENV=off`, `GOTOOLCHAIN=local`, and `CGO_ENABLED=1`.
Map a new test file under `chain/` to the supplied overlay source.
Supply the table values through `PTLC_RESEARCH_POOL_LOOKUPS` and
`PTLC_RESEARCH_POOL_MANAGERS`. Run the manifest's `packages` and select
its `top_level_tests` with an anchored `-run` expression. The recorded
test flags were `-json -count=1 -mod=readonly -vet=off -p=1 -parallel=2
-timeout=180s`.

The earlier source projection refused archive entries without Unix file
type bits. The successful projection verified the complete tree before
execution, and preserves that earlier refusal in the evidence record.
This finite comparison covers the named tests. NoM devnet execution,
hosted CI for this comparison, signer integration, live settlement,
canonicality, finality and independent assessment remain open.
Application and core remain **NO-GO**.
