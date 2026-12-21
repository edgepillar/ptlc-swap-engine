#!/bin/sh
# Measure how far a miner can push signet's median time past ahead of the
# clocks. Two nodes run a private signet: its challenge is OP_TRUE, neither
# listens nor connects, and blocks pass between them only as RPC calls. The
# second node's clock is fixed two hours and 25 seconds ahead. It makes six
# blocks, enough to set the median of the last eleven, and the first node is
# offered them until it takes them.
#
#   scripts/signet-clock-lead.sh
#
# `BitcoinNetwork::median_time_lead` relies on the result: 7,200 seconds.
# Needs bitcoind, bitcoin-cli and python3, and takes about a minute. The
# nodes and their data directories are removed at the end.
set -eu
DIR=$(mktemp -d)
PORT=${PORT:-18945}
HERE="-signet -datadir=$DIR/here -rpcport=$PORT"
AHEAD="-signet -datadir=$DIR/ahead -rpcport=$((PORT + 1))"
NODE="-signetchallenge=51 -listen=0 -connect=0 -dnsseed=0 -fixedseeds=0 -discover=0 -daemonwait"
# shellcheck disable=SC2086
here() { bitcoin-cli $HERE "$@"; }
# shellcheck disable=SC2086
ahead() { bitcoin-cli $AHEAD "$@"; }
# Stop the nodes and wait for their processes to end before removing the
# files.
cleanup() {
  pids=$(cat "$DIR"/*/signet/bitcoind.pid 2>/dev/null || true)
  here stop >/dev/null 2>&1 || true
  ahead stop >/dev/null 2>&1 || true
  tries=0
  for pid in $pids; do
    while kill -0 "$pid" 2>/dev/null && [ "$tries" -lt 150 ]; do
      sleep 0.2
      tries=$((tries + 1))
    done
  done
  rm -rf "$DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$DIR/here" "$DIR/ahead"
field() { python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
bitcoind -version | head -1
# shellcheck disable=SC2086
bitcoind $HERE $NODE >/dev/null
here createwallet w >/dev/null
ADDRESS=$(here -rpcwallet=w getnewaddress '' bech32m)
here generatetoaddress 12 "$ADDRESS" 2000000000 >/dev/null
# shellcheck disable=SC2086
bitcoind $AHEAD $NODE -mocktime=$(($(date +%s) + 7225)) >/dev/null
for height in $(seq 1 12); do
  ahead submitblock "$(here getblock "$(here getblockhash "$height")" 0)"
done
ahead generatetoaddress 6 "$ADDRESS" 2000000000 >/dev/null
for height in $(seq 13 18); do
  hash=$(ahead getblockhash "$height")
  block=$(ahead getblock "$hash" 0)
  time=$(ahead getblockheader "$hash" | field time)
  refused=
  while true; do
    now=$(date +%s)
    answer=$(here submitblock "$block")
    [ -n "$answer" ] || break
    refused="refused as $answer at $((time - now)) s ahead, "
    sleep 0.2
  done
  echo "block $height: ${refused}taken at $((time - now)) s ahead"
done
MEDIAN=$(here getblockchaininfo | field mediantime)
echo "median time past: $((MEDIAN - $(date +%s))) s ahead of the clock"
