# Third-party notices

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

The payout tests project account blocks from the research fixture
`compatibility/fixtures/nom_account_authorization_v1.json`, SHA-256
`98ded6b18c01b436cf92d409693ede954700e362690369e3fe81a782f1bcb4ce`.
The parent and unsigned payout preserve their selected hash inputs. The
signed recipient receive comes from the relocated authorization case.
Its signer differs from that payout's payee and the linkage check rejects
that combination. Integration controls use structural momentum views.
[Pinned account hash](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/nom/account_block.go#L230-L280).
