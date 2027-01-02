# Live tests and acceptance runs

What runs on real nodes: the demo, the acceptance suites and the ignored integration tests. `docs/DEVNET_SWAP.md` is the guide for a person who does a swap by hand.

## The demo

One command runs a complete swap on a fresh devnet:

```sh
GO_ZENON=$HOME/go-zenon make demo-v1a
GO_ZENON=$HOME/go-zenon make demo-v1b
```

`GO_ZENON` names a checkout of go-zenon's branch `dev-0.0.x`:

```sh
git clone --branch dev-0.0.x https://github.com/zenon-network/go-zenon $HOME/go-zenon
```

That is the original node, and the branch was called `dev` until the end of 2026. A plain clone gives `main`, which is another node since then, `go-zenon-v1`. It has the PTLC contract, but not this devnet: see [On go-zenon-v1](#on-go-zenon-v1). CI runs the demos on [`e4d3b59`](https://github.com/zenon-network/go-zenon/tree/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254).

`scripts/demo.sh` first says what is missing, if anything is. Then it:
1. starts the devnet with `scripts/start-devnet.sh`, building the image first if it is missing. That script runs `test/devnet/up.sh fast` and waits until all five nodes have the same third momentum. A node can start without finding another one and stay where it began, or find its port taken and not start at all, so the script starts everything again in both cases, twice at most. `DEMO_REUSE_DEVNET=1` keeps a devnet that is already running.
2. derives devnet test accounts 1 and 3 from the devnet mnemonic in that checkout, with `ptlc-swap devnet-seed`;
3. fuses plasma for Bob with `ptlc-swap devnet-fuse`;
4. runs both parties through the steps of the guide, over the directory mailbox. With `DEMO_TRANSPORT=tcp`, the parties talk over TCP on two free loopback ports instead, each with `--accept-from 127.0.0.1`. With `DEMO_TRANSPORT=call`, only Alice listens, and Bob connects to her.

For v1b it also starts a private `bitcoind` on regtest, on RPC port 18643, and mines a block every two seconds. With `DEMO_BITCOIN=signet`, that node runs a private signet instead: anyone may sign its blocks (`-signetchallenge=51`, which is `OP_TRUE`), and it connects to no other node. The demo needs `docker` with its `compose` plugin, `go`, `python3`, `curl` and, for v1b, Bitcoin Core.

## On go-zenon-v1

go-zenon has two nodes: the original one, which gets no new development, and `go-zenon-v1`, written anew for the same chain. `scripts/devnet-image-v1.sh` puts the second into the devnet of the first:

```sh
git clone --branch main https://github.com/zenon-network/go-zenon $HOME/go-zenon-v1
GO_ZENON=$HOME/go-zenon GO_ZENON_V1=$HOME/go-zenon-v1 scripts/devnet-image-v1.sh
```

From then on, all that this page describes runs on the new node, until `FAST=1 test/devnet/build-image.sh` in `$HOME/go-zenon` builds the image of the original one again. CI runs it at [`b8b3abd`](https://github.com/zenon-network/go-zenon/tree/b8b3abdb9f724dbffa00768713166159c633076a), which is v1.0.0-rc2. What it does in another way than the original node is in [`SAFETY.md`](SAFETY.md#known-limitations), under "Two kinds of NoM nodes".

Once, by hand, three nodes of the new kind and two of the original one made up one devnet, two of its three pillars new. Three swaps settled there with one party on each kind, one of them for bitcoin. Then both kinds were asked everything that the engine asks of a node, 267 questions, about each momentum, block, account and entry of that chain. Every answer was the same. Only for five requests that the engine does not make, such as a height of zero, did the text of the error differ.

## Continuous acceptance

`scripts/acceptance.sh demos|nom|bitcoin|live|crash|all|pools` runs the acceptance suites:
- `demos` runs three demos on a fresh devnet: v1a over TCP with two addresses, v1b over the mailbox, and v1b again on a private signet, over TCP with one address. So each transport runs end to end.
- `nom` runs the ignored live tests that need only the devnet. Six of them keep its nodes apart, so this suite needs the `docker` command. Two others fill its momentums. Then it publishes random calls of the PTLC contract, right and wrong ones, and reads the whole chain through the model of go-zenon that the offline tests use (`src/runtime/tests/world/replayed.rs`).
- `bitcoin` runs those that also need Bitcoin. Before that, it holds the model of a Bitcoin node, which the offline tests use, against the `bitcoind` in the path (`src/runtime/tests/fake_node/compared.rs`).
- `live` runs `nom` and `bitcoin`.
- `crash` runs the kill harness for both profiles.
- `all` runs `demos`, `live` and `crash` in that order.
- `pools` runs one swap while others fill the pools of all nodes anew every five seconds. It is no part of `all` here, since it needs nodes of its own: `go-zenon-v1` with room for 16 accounts in its pool, not for 16,384. Set `POOL_ACCOUNTS=16` for `scripts/devnet-image-v1.sh` to build them. That number is all that differs, so how such a node makes room is what the real one does ([`SAFETY.md`](SAFETY.md#known-limitations), "It makes room when its pool is full").

All but `demos` derive the funded devnet accounts and fuse plasma. `bitcoin` and `crash` then start their own regtest node.

The `Devnet acceptance` workflow runs this script on GitHub:
- **Nightly:** every suite, and `bitcoin` a second time on Bitcoin Core 28.0, the oldest release that v1b takes (`bitcoin-oldest`). All of it runs on both of go-zenon's nodes, but `pools` on `go-zenon-v1` only.
- **Weekly:** every suite on `go-zenon-v1` at the tip of its branch `dev`. The other runs use a pinned commit, so this shows early when a change there reaches the engine.
- **On demand:** the suite and the node you choose, at the pinned commit or at a commit or branch you name.
- **On a pull request that changes the engine, its live tests, the scripts or the workflow:** the demos, on both nodes.

There, the parts of `live` and `all` run side by side, each on a runner and a devnet of its own. One that fails can be run again without the others.

Each run builds the devnet image from a pinned commit of `dev-0.0.x`, and puts a pinned `go-zenon-v1` into it where it is to run on that. It installs Bitcoin Core from a release archive whose SHA-256 is pinned, and uploads the logs.

Before they send anything, the demo and the suites compare the first momentum behind the RPC URL with the one in the devnet's container (`scripts/own-devnet.sh`). Another node may hold the port, and its chain is not theirs to write to. `PTLC_DEVNET_ELSEWHERE=1` skips that.

The script records each test binary's exit status beside its log. A suite passes only if every binary exited with 0, passed at least one test and failed none, so a binary that compiled to no tests does not count as a pass. `crash` asks for both profiles, and the harness refuses v1b without a Bitcoin node instead of skipping it. A reused `ACCEPTANCE_WORK` directory gets its regtest node started again.

## Live tests

`tests/devnet_nom.rs`, `tests/devnet_swap.rs`, `tests/devnet_lost.rs`, `tests/devnet_crash.rs` and `tests/devnet_bitcoin.rs` are ignored integration tests against such a devnet. `devnet_bitcoin.rs` and half of `devnet_lost.rs` also need regtest. See their module documentation for the environment variables they read. Each `devnet_swap.rs` scenario also checks the contract's receive order and confirming-momentum rule; see [the devnet assumptions](MVP_PLAN.md#devnet-assumptions).

Six `devnet_swap.rs` scenarios keep some of the devnet's five nodes apart and join them again. Each node gets routes that drop its packets to the others, set by a helper container in its network namespace, so the nodes themselves are unchanged. The scenario waits until every connection between them has ended. Three split the devnet in two:
- **A reorganization drops Alice's Unlock.** Her node keeps one of the three pillars. That pillar confirms the Unlock and is then paused, so the other side gets ahead. Once her deadline has passed, the sides are joined, and her side rolls its momentums back.
- **A deep reorganization takes both Creates away.** The parties' node keeps one pillar, which confirms both Creates as deep as agreed and is then paused. Alice's runtime stops before the sides are joined. Started again afterwards, it keeps her Unlock back.
- **Alice's node is cut off.** It keeps no pillar, so its newest momentum grows old, and she holds her Unlock until the sides are joined.

In the fourth, **no pillar is a peer of Alice's node**. It still follows the chain, through the node that is no pillar. Her trial gets into no momentum, and she keeps `t` until the nodes are joined. In the fifth, both parties give their blocks to that other node too (`--also-rpc`), and settle while their own one still has no pillar.

In the sixth, **Bob's node is cut off** from all others right after he has told Alice of his entry. He takes `t` from a node of `--also-rpc`, and gives his Unlock to it. A momentum has it while his own node still knows nothing of Alice's.

Each of the six first waits until every node has come as far as the first of them, and after two minutes it fails with the name of one that has not. Otherwise a node that stands still lets a scenario fail much later, with its swap open, and the scenarios after it too.

The routes and the pause end with the test, also when it fails. If a run is killed before that, start the devnet again.

Two others have a third account fill the momentums. Its blocks pay three times the price and leave no room for another call of the contract. Each full momentum raises the price of fused plasma by a tenth:
- **Once both legs are funded.** Alice's Unlock and Bob's are confirmed all the same, since they pay enough from the start.
- **From the first send on.** The momentums pass over each party's Create, which then pays more.

`tests/devnet_lost.rs` runs the `ptlc-swap` command as the guide has it, and deletes a party's directory while its lock is out. What is left is a copy with the keys alone and the files of the swap:
- **Bob comes back once his own time to fund is over,** in both profiles. `adopt` finds his lock, his `run` answers Alice, and both legs settle.
- **Alice is left alone by a Bob who has gone.** `reclaim` finds her tokens and waits for them. For her bitcoin she has a new wallet, her keys and the agreement from Bob's directory: `refund` says how her node finds the payment, and pays it to an address of the new wallet.
- **Alice loses hers right after her Unlock.** `receive` waits for the contract to come to it, and takes in what it pays.

`tests/devnet_crash.rs` is the kill harness. It starts `run` with one of three test aids:
- `--abort-after-records N` aborts the process right after its N-th journal write;
- `--abort-after-prepared SEND`, for example `reclaim_short`, aborts it right after that send's bytes are journaled;
- `--abort-after-message KIND`, with `short_funded` or `nom_funded`, aborts it right after Bob journals that message, before it is delivered.

In each case the abort comes after a durable write and before the action that follows. The harness then starts `run` again and checks that every job still ends in settlement or in the expected refunds. With a regtest node configured, it runs the same jobs for v1b.

Each role is aborted once after each write `run` makes in a prompt settlement, and after two more as a margin or, for Bob in v1a, three: up to 15 in v1a, where Alice writes 13 and Bob 12, and up to 17 in v1b, where each role writes 15. A settlement that outlives one of its party's deadlines writes one more `Tick` for each, so a slow job can reach the last abort point. A full run then aborts that role later, one job at a time, until a job settles before its point. It fails if three more jobs still reach theirs, since no deadline explains those writes. In the refund job, Bob is aborted right after he journals his Reclaim, and Alice right after she journals her Reclaim or Bitcoin refund. In one more v1b job, Bob is aborted right after he journals his Bitcoin claim, before he broadcasts it, and runs again for 45 seconds with nothing behind his NoM node's address. His Bitcoin leg must be redeemed by then; only after that does he get his NoM node back. Two more jobs, one for each profile, abort Bob after he journals the message about his entry, and start him again without the node he needs to answer Alice's Unlock. The message must stay with him. In v1a he gets his NoM node back after 15 seconds, and both legs settle. In v1b his Bitcoin node stays away: he reclaims his entry on NoM and finishes, and Alice takes her refund. The in-memory models of both profiles crash each party after every write of a settlement, of a refund, and of a swap Bob never funds (`every_crash_point_still_*`, `every_v1b_crash_point_still_*`).
