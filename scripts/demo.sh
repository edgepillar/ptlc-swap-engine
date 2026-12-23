#!/bin/sh
# Run a complete swap between two ptlc-swap processes on local development
# networks: v1a (NoM to NoM) or v1b (NoM to Bitcoin on regtest, or on a
# private signet).
#
#   GO_ZENON=$HOME/go-zenon scripts/demo.sh v1a|v1b
#
# GO_ZENON is a checkout of go-zenon's dev branch. With Colima, it must live
# under the home directory. The script starts the devnet with test/devnet/up.sh
# fast, building the image first if it is missing; DEMO_REUSE_DEVNET=1 keeps
# a devnet that is already running. It derives two funded devnet test
# accounts from the devnet mnemonic in that checkout, and fuses plasma for
# Bob from Alice's account. For v1b it also starts a private bitcoind on
# regtest and mines a block every two seconds. DEMO_BITCOIN=signet uses a
# signet of its own instead: its challenge is OP_TRUE, so this node can make
# the blocks, and it connects to no other node.
#
# DEMO_TRANSPORT=tcp runs the parties over TCP on two free loopback ports,
# each accepting connections only from the loopback address, instead of the
# directory mailbox.
#
# Synthetic devnet keys only. Never point it at mainnet.
set -eu

PROFILE="${1:?usage: scripts/demo.sh v1a|v1b}"
case "$PROFILE" in v1a|v1b) ;; *) echo "unknown profile $PROFILE" >&2; exit 2 ;; esac
BITCOIN="${DEMO_BITCOIN:-regtest}"
# LEAD is how far the network's median time past may run ahead of the clocks.
case "$BITCOIN" in
  regtest) LEAD=0; BITCOIN_ARGS="" ;;
  signet)
    LEAD=7200
    BITCOIN_ARGS="-signetchallenge=51 -connect=0 -dnsseed=0 -fixedseeds=0 -discover=0"
    ;;
  *) echo "unknown DEMO_BITCOIN $BITCOIN" >&2; exit 2 ;;
esac
: "${GO_ZENON:?set GO_ZENON to a checkout of the dev branch of go-zenon}"

# Say what is missing before anything is built or started.
TOOLS="cargo curl python3"
[ "${DEMO_REUSE_DEVNET:-0}" = 1 ] || TOOLS="$TOOLS docker go"
[ "$PROFILE" = v1a ] || TOOLS="$TOOLS bitcoind bitcoin-cli"
MISSING=""
for tool in $TOOLS; do
  command -v "$tool" >/dev/null || MISSING="$MISSING $tool"
done
if [ -n "$MISSING" ]; then
  echo "the demo needs these programs:$MISSING" >&2
  exit 2
fi
if ! [ -x "$GO_ZENON/test/devnet/up.sh" ]; then
  echo "$GO_ZENON has no test/devnet/up.sh: check out go-zenon's dev branch there" >&2
  exit 2
fi
if [ "${DEMO_REUSE_DEVNET:-0}" != 1 ] && ! docker compose version >/dev/null 2>&1; then
  echo "docker has no compose plugin" >&2
  exit 2
fi
if [ "${DEMO_REUSE_DEVNET:-0}" != 1 ] && ! docker info >/dev/null 2>&1; then
  echo "docker does not answer: start it first" >&2
  exit 2
fi

RPC="${DEMO_RPC:-http://127.0.0.1:35997}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
chmod 700 "$WORK"
PIDS=""
cleanup() {
  for pid in $PIDS; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  if [ -d "$WORK/btc" ]; then
    bitcoin-cli "-$BITCOIN" -datadir="$WORK/btc" -rpcport=18643 stop >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
# dash, /bin/sh on Debian and Ubuntu, runs no EXIT trap on a signal.
trap 'exit 130' INT
trap 'exit 143' TERM
say() { printf '\n== %s\n' "$*"; }

say "building ptlc-swap"
(cd "$REPO" && cargo build --locked --quiet --release --bin ptlc-swap)
SWAP="$REPO/target/release/ptlc-swap"

if [ "${DEMO_REUSE_DEVNET:-0}" != 1 ]; then
  say "starting the devnet (fast variant)"
  if ! docker image inspect go-zenon-devnet-fast:latest >/dev/null 2>&1; then
    (cd "$GO_ZENON" && FAST=1 test/devnet/build-image.sh)
  fi
  (cd "$GO_ZENON" && test/devnet/up.sh fast >/dev/null)
fi
"$REPO/scripts/own-devnet.sh" "$RPC"

rpc() {
  curl -s -m 10 -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$RPC"
}
CHAIN=$(rpc ledger.getFrontierMomentum '[]' | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["chainIdentifier"])')
GENESIS=$(rpc ledger.getMomentumsByHeight '[1,1]' | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["list"][0]["hash"])')
if [ "$CHAIN" = 1 ]; then echo "refusing chain identifier 1" >&2; exit 1; fi

say "deriving devnet test accounts 1 (Alice) and 3 (Bob)"
sed -n 's/.*devMnemonic *= *"\([^"]*\)".*/\1/p' "$GO_ZENON/cmd/devnet-keygen/main.go" > "$WORK/mnemonic"
[ -s "$WORK/mnemonic" ] || { echo "no devnet mnemonic in $GO_ZENON" >&2; exit 1; }
"$SWAP" devnet-seed --mnemonic-file "$WORK/mnemonic" --index 1 --out "$WORK/alice.seed" >/dev/null
"$SWAP" devnet-seed --mnemonic-file "$WORK/mnemonic" --index 3 --out "$WORK/bob.seed" >/dev/null
"$SWAP" devnet-fuse --rpc "$RPC" --sponsor-seed-file "$WORK/alice.seed" --for-seed-file "$WORK/bob.seed" --qsr 1000

ALICE_BTC=""
BOB_BTC=""
if [ "$PROFILE" = v1b ]; then
  say "starting a private bitcoind on $BITCOIN"
  mkdir -m 700 "$WORK/btc"
  # shellcheck disable=SC2086
  bitcoind "-$BITCOIN" -datadir="$WORK/btc" -rpcport=18643 -port=18644 -listen=0 -txindex=1 \
    -fallbackfee=0.0002 $BITCOIN_ARGS -daemonwait >/dev/null
  btc() { bitcoin-cli "-$BITCOIN" -datadir="$WORK/btc" -rpcport=18643 "$@"; }
  # Signet blocks need about five million hashes each: more than the million
  # tries that generatetoaddress makes for a whole call unless told
  # otherwise. This is close to the most it takes, a 32-bit integer.
  mine() { btc generatetoaddress "$1" "$2" 2000000000 >/dev/null; }
  btc createwallet alice >/dev/null
  btc createwallet bob >/dev/null
  mine 101 "$(btc -rpcwallet=alice getnewaddress '' bech32m)"
  ALICE_ADDRESS=$(btc -rpcwallet=alice getnewaddress '' bech32m)
  BOB_ADDRESS=$(btc -rpcwallet=bob getnewaddress '' bech32m)
  MINER=$(btc -rpcwallet=alice getnewaddress '' bech32m)
  (while true; do mine 1 "$MINER" 2>/dev/null || true; sleep 2; done) &
  PIDS="$PIDS $!"
  ALICE_BTC="--bitcoin-address $ALICE_ADDRESS"
  BOB_BTC="--bitcoin-address $BOB_ADDRESS"
  BTC_RUN="--bitcoin-rpc http://127.0.0.1:18643 --bitcoin-cookie $WORK/btc/$BITCOIN/.cookie"
  BTC_GENESIS=$(btc getblockhash 0)
fi

say "creating both parties' keys"
# Bob's keystore is sealed with a synthetic demo passphrase.
(umask 077 && printf 'synthetic demo passphrase\n' > "$WORK/bob.passphrase")
BOB_KEYS="--passphrase-file $WORK/bob.passphrase"
# shellcheck disable=SC2086
"$SWAP" keygen --dir "$WORK/alice" --role alice --account-seed-file "$WORK/alice.seed" $ALICE_BTC > "$WORK/alice.card"
# shellcheck disable=SC2086
"$SWAP" keygen --dir "$WORK/bob" --role bob --account-seed-file "$WORK/bob.seed" $BOB_BTC $BOB_KEYS > "$WORK/bob.card"

NOW=$(date +%s)
EXPIRY=$((NOW + 300))
if [ "$PROFILE" = v1a ]; then
  cat > "$WORK/terms.json" <<JSON
{"profile": "v1a", "chain_id": $CHAIN, "genesis": "$GENESIS", "confirmations": 1,
 "long": {"token": "14e66318c6318c6318c6", "amount": "200000000", "expiry": $((EXPIRY + 120))},
 "short": {"token": "04066318c6318c6318c6", "amount": "3000000000", "expiry": $EXPIRY},
 "timing": {"confirm": 40, "skew": 10, "alice_window": 90, "bob_window": 40}}
JSON
  # Bob's own limits: what he pays and receives, how long his funds may stay
  # locked, and the time he needs to answer Alice's Unlock.
  cat > "$WORK/bob.limits" <<JSON
{"profile": "v1a",
 "receive": {"token": "14e66318c6318c6318c6", "amount": "200000000"},
 "pay": {"token": "04066318c6318c6318c6", "amount": "3000000000"},
 "lock_at_most": 360, "answer_at_least": 120, "confirmations_at_least": 1}
JSON
else
  cat > "$WORK/terms.json" <<JSON
{"profile": "v1b", "chain_id": $CHAIN, "genesis": "$GENESIS", "confirmations": 1,
 "nom": {"token": "04066318c6318c6318c6", "amount": "2500000000", "expiry": $EXPIRY},
 "bitcoin": {"network": "$BITCOIN", "genesis": "$BTC_GENESIS", "amount_sat": 150000,
             "locktime": $((EXPIRY + 120 + LEAD)), "fee_sat": 1000, "confirmations": 2},
 "timing": {"confirm": 40, "skew": 10, "alice_window": 90, "btc_confirm": 30, "btc_window": 60}}
JSON
  cat > "$WORK/bob.limits" <<JSON
{"profile": "v1b", "receive_sat": 149000, "fee_sat_at_least": 500, "fee_sat_at_most": 2000,
 "pay": {"token": "04066318c6318c6318c6", "amount": "2500000000"},
 "lock_at_most": 360, "answer_at_least": 120,
 "confirmations_at_least": 1, "bitcoin_confirmations_at_least": 2}
JSON
fi

case "${DEMO_TRANSPORT:-mailbox}" in
  mailbox)
    ALICE_LINK="--mailbox $WORK/mail"
    BOB_LINK="--mailbox $WORK/mail"
    ;;
  tcp)
    set -- $(python3 -c 'import socket
ports = []
for _ in range(2):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); ports.append(s); print(s.getsockname()[1])')
    ALICE_LINK="--listen 127.0.0.1:$1 --peer-address 127.0.0.1:$2 --accept-from 127.0.0.1"
    BOB_LINK="--listen 127.0.0.1:$2 --peer-address 127.0.0.1:$1 --accept-from 127.0.0.1"
    say "using TCP on ports $1 (Alice) and $2 (Bob)"
    ;;
  *) echo "unknown DEMO_TRANSPORT ${DEMO_TRANSPORT}" >&2; exit 2 ;;
esac

say "Alice offers, Bob accepts, both run"
"$SWAP" offer --dir "$WORK/alice" --peer "$WORK/bob.card" --terms "$WORK/terms.json" >/dev/null
# shellcheck disable=SC2086
"$SWAP" run --dir "$WORK/alice" --rpc "$RPC" $ALICE_LINK --for 900 \
  ${BTC_RUN:-} ${ALICE_BTC:+--bitcoin-wallet alice --bump-feerate 10} &
ALICE=$!
PIDS="$PIDS $ALICE"
# shellcheck disable=SC2086
"$SWAP" accept --dir "$WORK/bob" --peer "$WORK/alice.card" --expect "$WORK/bob.limits" $BOB_KEYS \
  $BOB_LINK --wait 60 >/dev/null
# shellcheck disable=SC2086
"$SWAP" run --dir "$WORK/bob" --rpc "$RPC" $BOB_LINK --for 900 ${BTC_RUN:-} $BOB_KEYS \
  ${BOB_BTC:+--bitcoin-wallet bob --bump-feerate 10} &
BOB=$!
PIDS="$PIDS $BOB"
# A party's status can be read while it runs: show both once Bob has funded.
while kill -0 "$BOB" 2>/dev/null; do
  if "$SWAP" status --dir "$WORK/bob" | grep -q "Create of the short entry .*, confirmed"; then
    say "status while both run"
    "$SWAP" status --dir "$WORK/alice"
    "$SWAP" status --dir "$WORK/bob"
    break
  fi
  sleep 1
done
wait "$BOB"
wait "$ALICE"

say "result"
"$SWAP" status --dir "$WORK/alice"
"$SWAP" status --dir "$WORK/bob"
for party in alice bob; do
  "$SWAP" status --dir "$WORK/$party" | grep -q "long redeemed, short redeemed, done"
done
echo "settled"
