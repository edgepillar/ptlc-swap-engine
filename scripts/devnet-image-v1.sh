#!/bin/sh
# Put the node go-zenon-v1 into the image of the fast devnet, in the place of
# the original go-zenon node. All that starts that devnet then runs on it:
# scripts/start-devnet.sh, the demo and the acceptance suites.
#
#   git clone --branch main https://github.com/zenon-network/go-zenon $HOME/go-zenon-v1
#   GO_ZENON=$HOME/go-zenon GO_ZENON_V1=$HOME/go-zenon-v1 scripts/devnet-image-v1.sh
#
# go-zenon-v1 is a node of its own, written anew, on go-zenon's branches main
# and dev. It has no devnet. So GO_ZENON is a checkout of the branch dev-0.0.x
# here too: its test/devnet starts the five nodes and checks them. This builds
# its image first if that is missing, and the node of GO_ZENON_V1 on this
# machine. The new node has the constants of the real network, where the fast
# devnet of the original one has an epoch of ten minutes and short locks for
# stakes. No swap depends on either.
#
# POOL_ACCOUNTS=16 builds a node whose pool has room for so many accounts, not
# for 16,384, for the suite `pools` of scripts/acceptance.sh. Nothing else
# changes, neither there nor in GO_ZENON_V1.
#
# To have the original node back: FAST=1 test/devnet/build-image.sh in GO_ZENON.
set -eu

: "${GO_ZENON:?set GO_ZENON to a checkout of the branch dev-0.0.x of go-zenon}"
: "${GO_ZENON_V1:?set GO_ZENON_V1 to a checkout of the branch main of go-zenon}"
IMAGE=go-zenon-devnet-fast:latest
if ! [ -x "$GO_ZENON/test/devnet/up.sh" ]; then
  echo "$GO_ZENON has no test/devnet/up.sh: check out go-zenon's branch dev-0.0.x there" >&2
  exit 2
fi
if ! [ -f "$GO_ZENON_V1/internal/vm/contracts/ptlc/methods.go" ]; then
  echo "$GO_ZENON_V1 has no go-zenon-v1: check out go-zenon's branch main there" >&2
  exit 2
fi

# up.sh compares the program in each container with this file.
PROGRAM="$GO_ZENON/build/linux-fast/znnd"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1 || ! [ -f "$PROGRAM" ]; then
  (cd "$GO_ZENON" && FAST=1 test/devnet/build-image.sh)
fi

CONTEXT="$(mktemp -d)"
trap 'rm -rf "$CONTEXT"' EXIT
ARCH="$(docker version --format '{{.Server.Arch}}')"
SMALL=""
if [ -n "${POOL_ACCOUNTS:-}" ]; then
  python3 -I - "$GO_ZENON_V1/internal/chain/account_pool.go" "$POOL_ACCOUNTS" "$CONTEXT" <<'POOL'
import json, pathlib, sys

source, accounts, context = pathlib.Path(sys.argv[1]).resolve(), int(sys.argv[2]), sys.argv[3]
text, limit = source.read_text(), "DefaultMaxUncommittedAccounts = 16_384\n"
if text.count(limit) != 1:
    sys.exit(f"{source} has another limit for the accounts in the pool")
changed = pathlib.Path(context, "account_pool.go")
changed.write_text(text.replace(limit, f"DefaultMaxUncommittedAccounts = {accounts}\n"))
pathlib.Path(context, "overlay.json").write_text(json.dumps({"Replace": {str(source): str(changed)}}))
POOL
  SMALL=", with room for $POOL_ACCOUNTS accounts in its pool"
fi
(cd "$GO_ZENON_V1" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" GOWORK=off \
  go build -trimpath -buildvcs=false ${SMALL:+-overlay "$CONTEXT/overlay.json"} \
  -o "$CONTEXT/znnd" ./cmd/znnd)
# up.sh notes when a node started, from a line that the original one prints.
# The label tells the live tests which node they are on.
cat > "$CONTEXT/start.sh" <<'START'
#!/bin/sh
echo "current time is $(date '+%Y-%m-%d %H:%M:%S')"
exec /entrypoint.sh "$@"
START
cat > "$CONTEXT/Dockerfile" <<DOCKER
FROM $IMAGE
LABEL ptlc-swap-engine.node=go-zenon-v1
COPY znnd /usr/local/bin/znnd
COPY start.sh /start.sh
RUN chmod +x /start.sh /usr/local/bin/znnd
ENTRYPOINT ["/start.sh"]
DOCKER
docker build -q -t "$IMAGE" "$CONTEXT"
# The container that built the original one wrote it as root.
rm -f "$PROGRAM"
cp "$CONTEXT/znnd" "$PROGRAM"
echo "$IMAGE runs go-zenon-v1 of $(git -C "$GO_ZENON_V1" rev-parse HEAD)$SMALL"
