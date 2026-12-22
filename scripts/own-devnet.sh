#!/bin/sh
# Refuse a NoM node that is not the one in the devnet's container.
#
#   scripts/own-devnet.sh http://127.0.0.1:35997
#
# Any other program can hold the devnet's port, and a node that listens on
# 127.0.0.1 hides the port that docker publishes. The demo and the acceptance
# suites would then send from the devnet's public test accounts on a chain
# that is not theirs. So the first momentum behind the URL has to be the
# container's. PTLC_DEVNET_ELSEWHERE=1 skips this, for a devnet that runs on
# another machine or under other names.
set -eu

URL="${1:?usage: scripts/own-devnet.sh <rpc url>}"
[ "${PTLC_DEVNET_ELSEWHERE:-0}" != 1 ] || exit 0

REQUEST='{"jsonrpc":"2.0","id":1,"method":"ledger.getMomentumsByHeight","params":[1,1]}'
JSON='Content-Type: application/json'
first() {
  python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["list"][0]["hash"])' 2>/dev/null || true
}
answers=$(curl -s -m 10 -H "$JSON" -d "$REQUEST" "$URL" | first)
inside=$(docker exec znnd-devnet-rpc \
  wget -qO- -T 10 --header "$JSON" --post-data "$REQUEST" http://localhost:35997 2>/dev/null | first)

if [ -z "$answers" ] || [ "$answers" != "$inside" ]; then
  echo "the node at $URL is not the one in the container znnd-devnet-rpc" >&2
  echo "  first momentum there: ${answers:-no answer}" >&2
  echo "  in the container:     ${inside:-no answer}" >&2
  echo "Something else may hold the port. Set PTLC_DEVNET_ELSEWHERE=1 if this is your devnet all the same." >&2
  exit 1
fi
