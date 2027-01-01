#!/usr/bin/env bash
# Live acceptance on local development networks, as the devnet workflow runs
# it: the demos, the ignored live tests, and the kill harness.
#
#   GO_ZENON=$HOME/go-zenon scripts/acceptance.sh demos|nom|bitcoin|live|crash|all|pools
#
# `live` is `nom`, the live tests that need only the devnet, and `bitcoin`,
# those that also need a bitcoind. The workflow runs the two side by side.
# `demos` starts a fresh devnet with scripts/start-devnet.sh. The others reuse
# a devnet that answers at PTLC_DEVNET_RPC, and otherwise start one the same
# way, so each suite also runs on its own. They derive devnet test accounts 1,
# 3, 8 and 9 from the devnet mnemonic of the GO_ZENON checkout, and fuse
# plasma for 3, 8 and 9 from account 1. `bitcoin` and `crash` start a private
# bitcoind on regtest (RPC port 18443) with a funded `alice` wallet. Six of
# the `nom` tests keep nodes of the devnet apart for a while. Logs go to
# $ACCEPTANCE_WORK/logs. Synthetic devnet keys only. Account 0 is left
# out: it is the producing address of the devnet pillar dev1, whose node
# sends contract updates from it on its own, so a test's block there can
# lose its height to one of them. `pools` is no part of `all`: it needs nodes
# of go-zenon-v1 with small pools, built with POOL_ACCOUNTS=16
# scripts/devnet-image-v1.sh.
set -euo pipefail

SUITE="${1:?usage: scripts/acceptance.sh demos|nom|bitcoin|live|crash|all|pools}"
case "$SUITE" in
  demos|nom|bitcoin|live|crash|all|pools) ;;
  *) echo "unknown suite $SUITE" >&2; exit 2 ;;
esac
: "${GO_ZENON:?set GO_ZENON to a checkout of the branch dev-0.0.x of go-zenon}"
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
# Ctrl-C and SIGTERM still stop bitcoind on the way out.
trap 'exit 130' INT
trap 'exit 143' TERM

demos() {
  say "demo v1a"
  # v1a runs over TCP with two addresses, v1b over the mailbox, and the last
  # one over TCP with one address, so each transport runs end to end.
  DEMO_TRANSPORT=tcp make -C "$REPO" demo-v1a 2>&1 | tee "$WORK/logs/demo-v1a.log" || true
  say "demo v1b"
  DEMO_REUSE_DEVNET=1 make -C "$REPO" demo-v1b 2>&1 | tee "$WORK/logs/demo-v1b.log" || true
  # The same on a private signet: its addresses, chain name and longer
  # locktime, with real proof of work in each block.
  say "demo v1b on a private signet"
  DEMO_REUSE_DEVNET=1 DEMO_BITCOIN=signet DEMO_TRANSPORT=call \
    make -C "$REPO" demo-v1b 2>&1 \
    | tee "$WORK/logs/demo-v1b-signet.log" || true
}

devnet() {
  if curl -s -m 5 -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"ledger.getFrontierMomentum","params":[]}' \
    "$PTLC_DEVNET_RPC" | grep -q '"result"'; then
    "$REPO/scripts/own-devnet.sh" "$PTLC_DEVNET_RPC"
    return 0
  fi
  say "starting the devnet (fast variant)"
  "$REPO/scripts/start-devnet.sh"
  "$REPO/scripts/own-devnet.sh" "$PTLC_DEVNET_RPC"
}

accounts() {
  [ -f "$WORK/seed1" ] && return 0
  say "deriving devnet test accounts and fusing plasma"
  (cd "$REPO" && cargo build --locked --quiet --release --bin ptlc-swap)
  sed -n 's/.*devMnemonic *= *"\([^"]*\)".*/\1/p' "$GO_ZENON/cmd/devnet-keygen/main.go" > "$WORK/mnemonic"
  [ -s "$WORK/mnemonic" ] || { echo "no devnet mnemonic in $GO_ZENON" >&2; exit 1; }
  for index in 1 3 8 9; do
    "$SWAP" devnet-seed --mnemonic-file "$WORK/mnemonic" --index "$index" --out "$WORK/seed$index" >/dev/null
  done
  for index in 3 8 9; do
    "$SWAP" devnet-fuse --rpc "$PTLC_DEVNET_RPC" --sponsor-seed-file "$WORK/seed1" \
      --for-seed-file "$WORK/seed$index" --qsr 1000
  done
}

btc() { bitcoin-cli -regtest -datadir="$BTC" "$@"; }
start_bitcoind() {
  bitcoind -regtest -datadir="$BTC" -txindex=1 -fallbackfee=0.0002 -listen=0 -daemonwait >/dev/null
}

bitcoin() {
  export PTLC_BITCOIN_RPC=http://127.0.0.1:18443
  export PTLC_BITCOIN_COOKIE="$BTC/regtest/.cookie"
  if [ -d "$BTC" ]; then
    btc getblockcount >/dev/null 2>&1 && return 0
    # The node of an earlier run in this work directory stopped with it.
    say "starting bitcoind on regtest again"
    start_bitcoind
    for wallet in alice bob; do
      btc loadwallet "$wallet" >/dev/null 2>&1 || btc -rpcwallet="$wallet" getwalletinfo >/dev/null
    done
    return 0
  fi
  say "starting bitcoind on regtest"
  mkdir -m 700 "$BTC"
  start_bitcoind
  btc createwallet alice >/dev/null
  btc createwallet bob >/dev/null
  btc generatetoaddress 101 "$(btc -rpcwallet=alice getnewaddress '' bech32m)" >/dev/null
}

seed() { cat "$WORK/seed$1"; }

# FEATURES, when set, names Cargo features to build the test with. Each
# test binary's exit status is kept beside its log, so that one failure
# does not stop the binaries after it and `check` still sees it. LOG, when
# set, names the log of a binary of which a suite runs only some tests.
ignored() {
  name="$1"
  log="${LOG:-$1}"
  shift
  say "$log"
  status=0
  (cd "$REPO" && cargo test --locked --release ${FEATURES:+--features "$FEATURES"} --test "$name" \
    -- --ignored --nocapture "$@") 2>&1 | tee "$WORK/logs/$log.log" || status=$?
  echo "$status" > "$WORK/logs/$log.status"
}

nom_tests() {
  devnet
  accounts
  (
    PTLC_DEVNET_FUNDER_SEED=$(seed 1) PTLC_DEVNET_RECIPIENT_SEED=$(seed 3)
    export PTLC_DEVNET_FUNDER_SEED PTLC_DEVNET_RECIPIENT_SEED
    ignored devnet_nom
  )
  swap_seeds
  ignored devnet_swap --test-threads 1 --skip pools_that_are_always_full
  ignored devnet_lost --test-threads 1 --skip bitcoin
  model nom-model the_model_tells_a_devnet_s_chain
}

# PTLC_DEVNET_POOL tells the test for how many accounts a pool has room.
pool_tests() {
  devnet
  accounts
  swap_seeds
  (
    export PTLC_DEVNET_POOL="${POOL_ACCOUNTS:-16}"
    ignored devnet_swap --test-threads 1 pools_that_are_always_full
  )
}

# The offline tests use models of both networks. `model NAME TEST` holds one of
# them against the real thing: `bitcoin-model` against the bitcoind in the path,
# of which the test starts nodes of its own, and `nom-model` against the chain
# of the devnet, with all that the tests before it have left there.
model() {
  say "$1"
  status=0
  (cd "$REPO" && cargo test --locked --release --lib -- --ignored --nocapture "$2") 2>&1 \
    | tee "$WORK/logs/$1.log" || status=$?
  echo "$status" > "$WORK/logs/$1.status"
}

bitcoin_tests() {
  model bitcoin-model the_model_answers_as_bitcoin_core_does
  devnet
  accounts
  bitcoin
  swap_seeds
  ignored devnet_bitcoin --test-threads 1
  (
    LOG=devnet_lost_bitcoin
    ignored devnet_lost --test-threads 1 bitcoin
  )
  (
    FEATURES=tls
    ignored devnet_tls
  )
}

swap_seeds() {
  PTLC_DEVNET_ALICE_SEED=$(seed 1) PTLC_DEVNET_BOB_SEED=$(seed 3)
  export PTLC_DEVNET_ALICE_SEED PTLC_DEVNET_BOB_SEED
}

live() {
  nom_tests
  bitcoin_tests
  check devnet_nom devnet_swap devnet_lost nom-model \
    bitcoin-model devnet_bitcoin devnet_lost_bitcoin devnet_tls
}

crash() {
  devnet
  accounts
  bitcoin
  (
    PTLC_DEVNET_SPONSOR_SEED=$(seed 1)
    PTLC_DEVNET_PAIRS="$(seed 1):$(seed 3),$(seed 8):$(seed 9)"
    # Every job of both profiles: the harness refuses v1b without a node.
    PTLC_CRASH_PROFILES=v1a,v1b
    export PTLC_DEVNET_SPONSOR_SEED PTLC_DEVNET_PAIRS PTLC_CRASH_PROFILES
    unset PTLC_CRASH_JOBS
    ignored devnet_crash
  )
  check devnet_crash
}

# Each named test binary exited with 0, passed at least one test and
# failed none: a binary that ran no test does not pass.
check() {
  failed=0
  for name in "$@"; do
    log="$WORK/logs/$name.log"
    if [ "$(cat "$WORK/logs/$name.status" 2>/dev/null)" != 0 ] \
      || ! grep -Eq '^test result: ok\. [1-9][0-9]* passed' "$log" \
      || grep -q "test result: FAILED\|^error\|panicked" "$log"; then
      echo "$name failed or ran no test; see $log" >&2
      failed=1
    fi
  done
  [ "$failed" = 0 ] || exit 1
}

demos_settled() {
  for demo in v1a v1b v1b-signet; do
    grep -q "^settled$" "$WORK/logs/demo-$demo.log" || {
      echo "demo $demo did not settle; see $WORK/logs/demo-$demo.log" >&2
      exit 1
    }
  done
}

case "$SUITE" in
  demos) demos; demos_settled ;;
  nom) nom_tests; check devnet_nom devnet_swap devnet_lost nom-model ;;
  bitcoin) bitcoin_tests; check bitcoin-model devnet_bitcoin devnet_lost_bitcoin devnet_tls ;;
  live) live ;;
  crash) crash ;;
  pools) pool_tests; check devnet_swap ;;
  all) demos; demos_settled; live; crash ;;
esac
say "acceptance suite '$SUITE' passed"
