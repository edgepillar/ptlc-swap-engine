#!/bin/sh
# Start a fresh devnet of go-zenon's branch dev-0.0.x, in its fast variant,
# and wait until its five nodes are one network.
#
#   GO_ZENON=$HOME/go-zenon scripts/start-devnet.sh
#
# A node can start without finding another one. It then answers, and may stay
# where it began, which test/devnet/up.sh does not see. So all nodes have to have
# the same third momentum. If they do not after two minutes, everything starts
# again, twice at most. The same goes for an up.sh that fails. A node can find
# its port taken, for example: Docker's name server listens inside each
# container, on a port that the system picks. What the nodes said last is shown
# before each new start.
# Builds the image first if it is missing. Ends the devnet that ran before.
set -eu

: "${GO_ZENON:?set GO_ZENON to a checkout of the branch dev-0.0.x of go-zenon}"
NODES="pillar pillar2 pillar3 rpc observer"
STARTS=3
CHECKS="${DEVNET_CHECKS:-60}"

# The hash of the third momentum of node $1, or what the node lacks.
third() {
  docker exec "znnd-devnet-$1" wget -qO- -T 5 --header 'Content-Type: application/json' \
    --post-data '{"jsonrpc":"2.0","id":1,"method":"ledger.getMomentumsByHeight","params":[3,1]}' \
    http://localhost:35997 2>/dev/null \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["list"][0]["hash"])' \
      2>/dev/null || echo "none"
}

joined() {
  check=0
  while [ "$check" -lt "$CHECKS" ]; do
    seen=""
    for node in $NODES; do
      seen="$seen$node $(third "$node")
"
    done
    case "$seen" in
      *" none"*) ;;
      *) [ "$(printf '%s' "$seen" | cut -d' ' -f2 | sort -u | wc -l)" -ne 1 ] || return 0 ;;
    esac
    check=$((check + 1))
    sleep 2
  done
  echo "the devnet's nodes are not one network. Their third momentums:" >&2
  printf '%s' "$seen" >&2
  return 1
}

# What each node said last. The next start removes it with the containers.
last_words() {
  for node in $NODES; do
    echo "== the last lines of $node"
    docker logs --tail 10 "znnd-devnet-$node" 2>&1 || true
  done >&2
}

if ! docker image inspect go-zenon-devnet-fast:latest >/dev/null 2>&1; then
  (cd "$GO_ZENON" && FAST=1 test/devnet/build-image.sh)
fi
start=1
while :; do
  if (cd "$GO_ZENON" && test/devnet/up.sh fast >/dev/null) && joined; then
    exit 0
  fi
  last_words
  if [ "$start" -ge "$STARTS" ]; then
    exit 1
  fi
  start=$((start + 1))
  echo "starting the devnet again" >&2
done
