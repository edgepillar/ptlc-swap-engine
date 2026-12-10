# Third-party notices

The two-leaf Bitcoin funding profile implements the public script policy
used by the community simulator. Its Rust implementation and synthetic
conformance vectors are independent. The vectors cover small height opcodes,
the BIP65 height-to-time threshold and signed script-number padding. The
pinned Rust core computes the BIP341 public commitment.
[Community script policy](https://github.com/sol-znn/ptlc-console/blob/3b6e5601da164c2c8a8274eac1a1a507924e9697/sim/btc/btc.go#L49-L104).
[BIP65](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0065.mediawiki).

The RPC field layout follows the published account-block schema in go-zenon
at `d44923bb3407adb8fe7649d33e6b4e47af861cd7`. The decoder is independently
implemented using the field types and formats specified by that schema.
[Account-block fields](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/nom/account_block.go#L491-L528).
[RPC wrapper](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/rpc/api/ledger_types.go#L43-L82).

`rpc/api/ledger.go`, `rpc/api/ledger_types.go` and `chain/nom/account_block.go`
have matching Git blobs at the release pin and dev revision
`e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254`.

The local RPC JSON fixtures project existing signed synthetic values from
`ptlc-crypto-core/tests/nom_send_v1.json`. No node or wallet generated the
projection. The source fixture SHA-256 is
`0474c6b5d2e98da3c6ce574d45315b2c87c8527c8a5a46be324d0cc566401496`.

`fixtures/nom_send_v1.json` and `fixtures/nom_original_v1.json` are
byte-identical copies of `tests/nom_send_v1.json` and
`tests/nom_original_v1.json` from `ptlc-crypto-core` at the revision pinned
in `Cargo.toml`. Their SHA-256 digests are
`0474c6b5d2e98da3c6ce574d45315b2c87c8527c8a5a46be324d0cc566401496` and
`edcc3975e31a9bf51950de5ba969e41e5c1bb8dab34e2b7a6e4079640024c813`.
The unit tests check both digests, and CI compares both copies with the
Cargo-locked core source. The core is distributed by the same contributors
under the same MIT OR Apache-2.0 terms.
[Pinned core fixtures](https://github.com/edgepillar/ptlc-crypto-core/tree/6a60acfa628a4a985e34288ec6c1fa5901a3522b/tests).

`fixtures/nom_block_parity_v1.json` holds public synthetic vectors produced
by running go-zenon `e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254`: its
`ABIPtlc` and `ABIPlasma` method packer, `AccountBlock.ComputeHash` and the
`ToNomMarshalJson` wire form. Go's standard library signed the block hashes
with Ed25519 seeds derived from public labels. The file contains output data
only, no go-zenon source. Its SHA-256 is
`0aec0d50a30a87b5127d7453ca23964fb032393a7159d6f29f3fa2efa9f52736`, which the
NoM unit tests check.

The RPC codec uses [`base64` 0.22.1](https://crates.io/crates/base64/0.22.1)
(MIT or Apache-2.0) and [`bech32` 0.11.0](https://crates.io/crates/bech32/0.11.0)
(MIT) as Cargo dependencies. Their original licenses remain with the crates.

The momentum tests project structural vectors from
`compatibility/fixtures/nom_momentum_v1.json` in the research repository.
The source fixture SHA-256 is
`6a3988d6f02eb2818ff5e3e5d51f861a8ff0ce9c09333641eb20ba362c4fc28c`.
These vectors carry placeholder signatures and cover hash layout and branch
relations in a test-only structural check. Two signed momentum originals
come from `compatibility/fixtures/nom_multi_rollback_v1.json`, SHA-256
`d85de2a620b0cffc209eb4b84ccbab1b949e4da42174f1d3c715f21fa39aea98`.
The projection preserves their signed values and header order, with RPC text
encodings for addresses, hashes and binary fields. No new signatures were
generated. The view verifier uses the release-pinned hash layout and the
existing SHA3 and Ed25519 dependencies.

`fixtures/nom_momentum_patch_v1.json` preserves the two raw
`exact_apply_patch_hex` values from `preserved-batch-two-actual-pops`, keyed
by their signed momentum hashes. The second patch is empty. The fixture's
SHA-256 is `baee8cf033644a8623e97a8d9d6b69aa910827377a7bb4930d92bce8a669f8c2`.
The source is distributed under the same MIT notice in [LICENSE-MIT](LICENSE-MIT).
[Pinned source fixture](https://github.com/edgepillar/ptlc-research/blob/5d0b459e94869b9f724bceea00c68b9b98fe4da8/compatibility/fixtures/nom_multi_rollback_v1.json).

`fixtures/nom_momentum_snapshot_v1.json` preserves the exact
`global_dump_hex` of the `before-insertion` and `after-insertion` checkpoints
from the same synthetic record, keyed by momentum hash. The fixture SHA-256
is `efb1f308b760cd06d81fe80e61a7d729805212ba6d9873cfea406511b3da428f`.
The dumps were captured by the published native harness against source
`45e1bbb48ce6fc19d44c5fbf59ccf5784981fced`.
[Pinned native fixture generator](https://github.com/edgepillar/ptlc-research/blob/5d0b459e94869b9f724bceea00c68b9b98fe4da8/compatibility/nom_multi_rollback_test.go.txt#L168-L195).

`fixtures/nom_long_create_native_patch_v1.json` projects the exact
`after_vm_patch_hex` bytes, source hashes and public entry identifiers from
the `long-create` event of the `complete` bilateral graph record. The fixture
SHA-256 is `4bbaea07151c564c06ce0b39d8e43912bc47485af0c2a26533f75d6e59e9ae1a`.
The retained account patch supplies a native storage-encoding control.
Chain state verification uses the signed momentum patch commitment.
[Pinned bilateral graph fixture](https://github.com/edgepillar/ptlc-research/blob/5d0b459e94869b9f724bceea00c68b9b98fe4da8/compatibility/fixtures/nom_bilateral_graph_v1.json).

The patch reader is independently implemented from the release-pinned
commitment and the wire format emitted by the selected GoLevelDB dependency.
[NoM momentum packing](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/supervisor.go#L435-L460).
[NoM patch commitment](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/common/db/patch.go#L184-L190).
[GoLevelDB record encoding](https://github.com/syndtr/goleveldb/blob/2ae1ddf74ef7/leveldb/batch.go#L82-L105).

The payout tests project account blocks from the research fixture
`compatibility/fixtures/nom_account_authorization_v1.json`, SHA-256
`98ded6b18c01b436cf92d409693ede954700e362690369e3fe81a782f1bcb4ce`.
The parent and unsigned payout preserve their selected hash inputs. The
signed recipient receive comes from the relocated authorization case.
Its signer differs from that payout's payee and the linkage check rejects
that combination. Integration controls use structural momentum views.
[Pinned account hash](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/nom/account_block.go#L230-L280).
