#!/bin/sh
# Watch Bitcoin Core's fee estimate through a fee spike on a private regtest
# node. Blocks are made small (-blockmaxweight) so that transactions compete
# for space. A calm phase sends low-fee transactions that all confirm; the
# spike adds high-fee ones and leaves the low-fee ones waiting. Each block
# prints estimatesmartfee for targets 2 and 6 and the mempool size.
#
#   scripts/fee-spike-regtest.sh            # 25 calm blocks, 15 spike blocks
#   CALM=40 SPIKE=30 HIGH=5 scripts/fee-spike-regtest.sh
#
# HIGH is the number of 50 sat/vB transactions per spike block (10 by
# default, more than a block holds). Needs bitcoind and bitcoin-cli. The
# node and its data directory are removed at the end. Regtest only.
set -eu
DIR=$(mktemp -d)
PORT=${PORT:-18943}
b() { bitcoin-cli -regtest -datadir="$DIR" -rpcport="$PORT" "$@"; }
# Stop the node and wait for its process to end before removing its files.
cleanup() {
  pid=$(cat "$DIR/regtest/bitcoind.pid" 2>/dev/null || true)
  b stop >/dev/null 2>&1 || true
  tries=0
  while [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && [ "$tries" -lt 150 ]; do
    sleep 0.2
    tries=$((tries + 1))
  done
  rm -rf "$DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
bitcoind -regtest -datadir="$DIR" -listen=0 -rpcport="$PORT" -fallbackfee=0.0002 \
  -blockmaxweight=12000 -daemonwait >/dev/null
b createwallet w >/dev/null
ADDRESS=$(b -rpcwallet=w getnewaddress '' bech32m)
for _ in 1 2 3 4 5 6; do b generatetoaddress 50 "$ADDRESS" >/dev/null; done
estimate() {
  b estimatesmartfee "$1" | python3 -c 'import sys, json
d = json.load(sys.stdin)
if "feerate" in d:
    print("%.1f sat/vB (%s)" % (d["feerate"] * 1e5, d.get("estimator", "?")))
else:
    print("none")'
}
pool() { b getmempoolinfo | python3 -c 'import sys, json; print(json.load(sys.stdin)["size"])'; }
send() {
  i=0
  while [ "$i" -lt "$1" ]; do
    b -rpcwallet=w -named sendtoaddress address="$ADDRESS" amount=0.01 fee_rate="$2" >/dev/null
    i=$((i + 1))
  done
}
bitcoind -version | head -1
n=0
while [ "$n" -lt "${CALM:-25}" ]; do send 4 2; b generatetoaddress 1 "$ADDRESS" >/dev/null; n=$((n + 1)); done
echo "calm: target 2 $(estimate 2), target 6 $(estimate 6), mempool $(pool)"
n=1
while [ "$n" -le "${SPIKE:-15}" ]; do
  send "${HIGH:-10}" 50
  send 4 2
  b generatetoaddress 1 "$ADDRESS" >/dev/null
  echo "spike block $n: target 2 $(estimate 2), target 6 $(estimate 6), mempool $(pool)"
  n=$((n + 1))
done
