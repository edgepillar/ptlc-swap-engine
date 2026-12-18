# Third-party notices

The two-leaf Bitcoin funding profile implements the public script policy
used by the community simulator. Its Rust implementation and synthetic
conformance vectors are independent. The vectors cover small height opcodes,
the BIP65 height-to-time threshold and signed script-number padding. The
pinned Rust core computes the BIP341 public commitment.
[Community script policy](https://github.com/sol-znn/ptlc-console/blob/3b6e5601da164c2c8a8274eac1a1a507924e9697/sim/btc/btc.go#L49-L104).
[BIP65](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0065.mediawiki).

The RPC field parsers follow the published account-block schema in go-zenon
at `d44923bb3407adb8fe7649d33e6b4e47af861cd7`. They are independently
implemented using the field types and formats specified by that schema.
[Account-block fields](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/nom/account_block.go#L491-L528).
[RPC wrapper](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/rpc/api/ledger_types.go#L43-L82).

`rpc/api/ledger.go`, `rpc/api/ledger_types.go` and `chain/nom/account_block.go`
have matching Git blobs at the release pin and dev revision
`e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254`.

`fixtures/nom_send_v1.json` is a byte-identical copy of
`tests/nom_send_v1.json` from `ptlc-crypto-core` at the revision pinned in
`Cargo.toml`. Its SHA-256 digest is
`0474c6b5d2e98da3c6ce574d45315b2c87c8527c8a5a46be324d0cc566401496`. CI
compares the copy with the Cargo-locked core source. The core is distributed
by the same contributors under the same MIT OR Apache-2.0 terms.
[Pinned core fixtures](https://github.com/edgepillar/ptlc-crypto-core/tree/17f65fd69e92add4b484f2eb806fc5099fa2f7c5/tests).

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

A sealed keystore uses [`argon2` 0.6.0](https://crates.io/crates/argon2/0.6.0) and
[`chacha20poly1305` 0.11.0](https://crates.io/crates/chacha20poly1305/0.11.0) from the
RustCrypto project, both under MIT or Apache-2.0, as Cargo dependencies. Their
original licenses remain with the crates.

With the `tls` feature, the HTTP client uses
[`rustls` 0.23.46](https://crates.io/crates/rustls/0.23.46) (Apache-2.0, ISC
or MIT) and [`ring` 0.17.14](https://crates.io/crates/ring/0.17.14) (Apache-2.0
and ISC) as Cargo dependencies, with `rustls-webpki` (ISC), `untrusted` (ISC),
`rustls-pki-types`, `once_cell` and `getrandom` (each MIT or Apache-2.0)
beneath them. Their original licenses remain with the crates.

The Phase 1 recovery and review code, its fixtures and the go-zenon test
overlays it used, with their notices, are kept in release
[`phase1-archive-v1`](https://github.com/edgepillar/ptlc-swap-engine/releases/tag/phase1-archive-v1).
