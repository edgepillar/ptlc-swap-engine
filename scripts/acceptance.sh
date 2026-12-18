#!/bin/sh
# Live acceptance on local development networks, as the devnet workflow runs
# it: the two demos, the ignored live tests, and the kill harness.
#
#   GO_ZENON=$HOME/go-zenon scripts/acceptance.sh demos|live|crash|all
#
# `demos` starts a fresh devnet with test/devnet/up.sh fast. `live` and
# `crash` reuse a devnet that answers at PTLC_DEVNET_RPC, and otherwise start
# one the same way, so each suite also runs on its own. They derive devnet
# test accounts 0, 1, 3, 8 and 9 from the devnet mnemonic of the GO_ZENON
# checkout, fuse plasma for 3, 8 and 9 from account 1, and start a private
# bitcoind on regtest (RPC port 18443) with a funded `alice` wallet. Logs go
# to $ACCEPTANCE_WORK/logs. Synthetic devnet keys only.
set -eu

SUITE="${1:?usage: scripts/acceptance.sh demos|live|crash|all}"
case "$SUITE" in demos|live|crash|all) ;; *) echo "unknown suite $SUITE" >&2; exit 2 ;; esac
: "${GO_ZENON:?set GO_ZENON to an upstream go-zenon checkout}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${ACCEPTANCE_WORK:-$(mktemp -d)}"
mkdir -p "$WORK/logs"
chmod 700 "$WORK"
export PTLC_DEVNET_RPC="${PTLC_DEVNET_RPC:-http://127.0.0.1:35997}"
SWAP="$REPO/target/release/ptlc-swap"
BTC="$WORK/btc"

say() { printf '\n== %s\n' "$*"; }
cleanup() {
  if [ -d "$BTC" ]; then
    bitcoin-cli -regtest -datadir="$BTC" stop >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

demos() {
  say "demo v1a"
  # v1a runs over TCP and v1b over the mailbox, so both transports run end
  # to end.
  DEMO_TRANSPORT=tcp make -C "$REPO" demo-v1a 2>&1 | tee "$WORK/logs/demo-v1a.log"
  say "demo v1b"
  DEMO_REUSE_DEVNET=1 make -C "$REPO" demo-v1b 2>&1 | tee "$WORK/logs/demo-v1b.log"
}

devnet() {
  if curl -s -m 5 -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"ledger.getFrontierMomentum","params":[]}' \
    "$PTLC_DEVNET_RPC" | grep -q '"result"'; then
    return 0
  fi
  say "starting the devnet (fast variant)"
  if ! docker image inspect go-zenon-devnet-fast:latest >/dev/null 2>&1; then
    (cd "$GO_ZENON" && FAST=1 test/devnet/build-image.sh)
  fi
  (cd "$GO_ZENON" && test/devnet/up.sh fast >/dev/null)
}

accounts() {
  [ -f "$WORK/seed1" ] && return 0
  say "deriving devnet test accounts and fusing plasma"
  (cd "$REPO" && cargo build --quiet --release --bin ptlc-swap)
  sed -n 's/.*devMnemonic *= *"\([^"]*\)".*/\1/p' "$GO_ZENON/cmd/devnet-keygen/main.go" > "$WORK/mnemonic"
  [ -s "$WORK/mnemonic" ] || { echo "no devnet mnemonic in $GO_ZENON" >&2; exit 1; }
  for index in 0 1 3 8 9; do
    "$SWAP" devnet-seed --mnemonic-file "$WORK/mnemonic" --index "$index" --out "$WORK/seed$index" >/dev/null
  done
  for index in 3 8 9; do
    "$SWAP" devnet-fuse --rpc "$PTLC_DEVNET_RPC" --sponsor-seed-file "$WORK/seed1" \
      --for-seed-file "$WORK/seed$index" --qsr 1000
  done
}

bitcoin() {
  [ -d "$BTC" ] && return 0
  say "starting bitcoind on regtest"
  mkdir -m 700 "$BTC"
  bitcoind -regtest -datadir="$BTC" -txindex=1 -fallbackfee=0.0002 -listen=0 -daemonwait >/dev/null
  btc() { bitcoin-cli -regtest -datadir="$BTC" "$@"; }
  btc createwallet alice >/dev/null
  btc createwallet bob >/dev/null
  btc generatetoaddress 101 "$(btc -rpcwallet=alice getnewaddress '' bech32m)" >/dev/null
  export PTLC_BITCOIN_RPC=http://127.0.0.1:18443
  export PTLC_BITCOIN_COOKIE="$BTC/regtest/.cookie"
}

seed() { cat "$WORK/seed$1"; }

# FEATURES, when set, names Cargo features to build the test with.
ignored() {
  name="$1"
  shift
  say "$name"
  (cd "$REPO" && cargo test --release ${FEATURES:+--features "$FEATURES"} --test "$name" \
    -- --ignored --nocapture "$@") 2>&1 | tee "$WORK/logs/$name.log"
}

live() {
  devnet
  accounts
  bitcoin
  (
    PTLC_DEVNET_FUNDER_SEED=$(seed 1) PTLC_DEVNET_RECIPIENT_SEED=$(seed 0)
    export PTLC_DEVNET_FUNDER_SEED PTLC_DEVNET_RECIPIENT_SEED
    ignored devnet_nom
  )
  (
    PTLC_DEVNET_ALICE_SEED=$(seed 1) PTLC_DEVNET_BOB_SEED=$(seed 3)
    export PTLC_DEVNET_ALICE_SEED PTLC_DEVNET_BOB_SEED
    ignored devnet_swap --test-threads 1
    ignored devnet_bitcoin --test-threads 1
  )
  (
    FEATURES=tls
    ignored devnet_tls
  )
}

crash() {
  devnet
  accounts
  bitcoin
  (
    PTLC_DEVNET_SPONSOR_SEED=$(seed 1)
    PTLC_DEVNET_PAIRS="$(seed 1):$(seed 3),$(seed 8):$(seed 9)"
    export PTLC_DEVNET_SPONSOR_SEED PTLC_DEVNET_PAIRS
    ignored devnet_crash
  )
}

# `set -o pipefail` is not POSIX, so each `tee` pipeline is checked here.
check() {
  if grep -q "test result: FAILED\|^error\|panicked" "$WORK"/logs/*.log 2>/dev/null; then
    echo "a suite failed; see $WORK/logs" >&2
    exit 1
  fi
}

demos_settled() {
  for log in "$WORK"/logs/demo-*.log; do
    [ -f "$log" ] || continue
    grep -q "^settled$" "$log" || { echo "$log did not settle" >&2; exit 1; }
  done
}

case "$SUITE" in
  demos) demos; demos_settled ;;
  live) live; check ;;
  crash) crash; check ;;
  all) demos; demos_settled; live; check; crash; check ;;
esac
say "acceptance suite '$SUITE' passed"
