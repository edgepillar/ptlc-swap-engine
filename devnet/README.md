# Local RC3 devnet

The runner starts the five stock devnet roles for a read-only smoke test.
It selects go-zenon `0.0.11-rc3` at
[`d44923bb3407adb8fe7649d33e6b4e47af861cd7`](https://github.com/zenon-network/go-zenon/tree/d44923bb3407adb8fe7649d33e6b4e47af861cd7).
The roles use an internal Compose bridge and in-memory chain data. The
Compose plan has no published host ports, bind mounts or persistent data
volumes. The runner refuses a project name with existing resources.

The plan check resolves the effective Compose model without contacting the
daemon.

```sh
python3 -B devnet/runner.py plan --project ptlc-rc3-local
python3 -B -m unittest discover -s devnet
```

The unit tests simulate the Docker responses. They cover rejection of an
existing project, a mismatched image, a published port and a mismatched
genesis.

For a runtime check, supply an already built local image tagged
`ptlc-go-zenon:0.0.11-rc3`, its exact image ID, and a separately computed
stock genesis momentum. Build from the selected upstream tree with image
labels `org.opencontainers.image.revision` and `org.zenon.source-tree`.
The expected tree is `6e76b81ca56a1fca3c5de172319681bc371801c9`.
The pinned [genesis helper](https://github.com/zenon-network/go-zenon/tree/d44923bb3407adb8fe7649d33e6b4e47af861cd7/test/devnet/genesishash)
computes the momentum from the pinned stock genesis. Keep source, image and
build inputs under the operator's local custody.

```sh
python3 -B devnet/runner.py start --project ptlc-rc3-local \
  --socket "$DOCKER_SOCKET" --image-id "$IMAGE_ID" --genesis-momentum "$GENESIS_MOMENTUM"
```

The runtime check verifies every container's image and compares each role's
genesis hash with the independently selected value. Its RPC requests read
the frontier and the first momentum from inside each container. A successful
result reports `READ_ONLY_READY`. This milestone covers local startup and
read-only chain observation. Swap execution and application readiness keep
their own acceptance gates. Keep any failed project available for diagnosis
and use a fresh project name for a new run.
