# Devnet overlays and the RC3 runner

The MVP runs on the upstream go-zenon devnet (`test/devnet`); see `../docs/DEVNET_SWAP.md`. This directory keeps two older pieces.

## Account fixtures on pinned upstream revisions

The [offline qualification workflow](../.github/workflows/qualification.yml) runs the same account and codec tests on RC3 and on a pinned go-zenon `dev` revision. Each job:
- checks its upstream commit and Go version;
- installs the `*_test.go.txt` overlays of this directory into the upstream tree;
- runs the selected tests.

The four account tests cover:
- v1a: Unlock, Reclaim and payout receipt;
- v1b: Create, Unlock, Reclaim and refund credit.

The codec test uses `../fixtures/nom_original_v1.json`, a byte-identical copy of the published Rust original-byte corpus at the engine's pinned core revision. In it, Go verifies the block hashes and account signatures of the 12 selected originals.

## The RC3 runner (frozen)

`runner.py` and the other Python tools started and qualified an isolated go-zenon `0.0.11-rc3` devnet for Phase 1. Their unit tests still run in CI:

```sh
python3 -B -m unittest discover -s devnet
```

Running the tools against a devnet needs records that now live in the [`evidence-archive-v1`](https://github.com/edgepillar/ptlc-swap-engine/releases/tag/evidence-archive-v1) release, together with their full procedures. Check out that tag to use them.
