# Running a swap on local development networks

`ptlc-swap` runs one side of a swap. Each side has its own process, keys, journal and node connections. `ptlc-swap help` lists its commands and options. Two profiles exist:
- **v1a** swaps NoM for NoM.
- **v1b** swaps NoM for Bitcoin, on Bitcoin Core regtest or signet.

> **Local development networks and synthetic keys only.** The runtime refuses chain identifier 1. It also refuses a node whose chain identifier or genesis momentum differs from the agreement. Keys are kept in a file in the session directory, in plain text unless `--passphrase-file` seals it. The core library still records application use as NO-GO.

## Demo

One command runs a complete swap on a fresh devnet:

```sh
GO_ZENON=$HOME/go-zenon make demo-v1a
GO_ZENON=$HOME/go-zenon make demo-v1b
```

`GO_ZENON` names a checkout of go-zenon's `dev` branch:

```sh
git clone --branch dev https://github.com/zenon-network/go-zenon $HOME/go-zenon
```

A plain clone gives `master`, which has neither the devnet nor the PTLC contract. CI runs the demos on [`e4d3b59`](https://github.com/zenon-network/go-zenon/tree/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254).

`scripts/demo.sh` first says what is missing, if anything is. Then it:
1. starts the devnet with `test/devnet/up.sh fast`, building the image first if it is missing. `DEMO_REUSE_DEVNET=1` keeps a devnet that is already running.
2. derives devnet test accounts 1 and 3 from the devnet mnemonic in that checkout, with `ptlc-swap devnet-seed`;
3. fuses plasma for Bob with `ptlc-swap devnet-fuse`;
4. runs both parties through the steps below, over the directory mailbox. With `DEMO_TRANSPORT=tcp`, the parties talk over TCP on two free loopback ports instead, each with `--accept-from 127.0.0.1`.

For v1b it also starts a private `bitcoind` on regtest, on RPC port 18643, and mines a block every two seconds. With `DEMO_BITCOIN=signet`, that node runs a private signet instead: anyone may sign its blocks (`-signetchallenge=51`, which is `OP_TRUE`), and it connects to no other node. The demo needs `docker` with its `compose` plugin, `go`, `python3`, `curl` and, for v1b, Bitcoin Core.

## 1. Start a devnet

Use the upstream go-zenon devnet scripts in `test/devnet`. Colima shares only the home directory with its VM, so the go-zenon checkout must live under `$HOME`.

```sh
test/devnet/build-image.sh            # or FAST=1 for the fast variant
test/devnet/up.sh all-on              # or: up.sh fast
```

Both variants enforce the PTLC spork from genesis. The HTTP RPC endpoint is `http://127.0.0.1:35997`.

On some hosts, `all-on` stops producing momentums at height 2, while `fast` keeps producing. `fast` runs on libp2p from genesis. Its test constants shorten epochs, stakes and bridge timers, but do not touch the PTLC contract.

## 2. Create each party's keys

Each party needs a devnet account of its own, for this session only: the runtime may replace every block of the account that waits for a momentum, also one that another program sent. With fused plasma, its blocks pay with plasma. Without it, the runtime pays each block with proof of work. A search takes a few seconds on a recent laptop and a minute or more on a small CI machine, and its time varies widely from block to block. A round searches for at most 30 s, so that the round's other actions, such as a Bitcoin claim, still run, and the next round searches again from a fresh random nonce. Each try succeeds with the same chance, so this costs no expected time. Choose `alice_window` and `bob_window` so that the party without plasma can fund, or answer Alice's Unlock, even after a slow search. The runtime refuses a block that is ready only after its deadline. Once `t` is out, an Unlock does not wait for the next round's search: it goes out as soon as it pays the price, and the next rounds search on for more. An Unlock pays with nearly all the fused plasma of its account, which has it back once the Unlock is confirmed. The more QSR is fused for the account, the harder it is for a peer to hold the Unlock back by filling the momentums (`docs/SAFETY.md`, Known limitations). With less than about 80 fused QSR, an Unlock needs proof of work too, since it is to pay twice the least price. The funder of each leg also needs that leg's token. Put the account's 32-byte Ed25519 seed, in hexadecimal, into a file with mode 0600. `keygen` refuses any other. Then run:

```sh
ptlc-swap keygen --dir alice --role alice --account-seed-file alice.seed > alice.card
ptlc-swap keygen --dir bob   --role bob   --account-seed-file bob.seed   > bob.card
```

`keygen` creates the session directory with mode 0700 and writes `keys-v1.json` with mode 0600. The directory must not exist yet. `keygen` checks the seed file, the address and the passphrase first, so a `keygen` refused for its inputs creates no directory. The keystore holds:
- the account seed;
- a fresh identity key for peer messages;
- a fresh BIP340 lock key for the leg this party funds, from which the entry's own lock is made;
- for Alice only, the adaptor secret `t`.

The card holds only the public half. The parties exchange cards before the offer.

**Sealed keystore.** With `--passphrase-file P`, `keygen` writes `keys-sealed-v1.json` instead:
- **The passphrase.** It is the first line of `P`, at least 12 bytes. `P` must be a regular file only its owner can read.
- **Encryption.** A key derived with Argon2id (64 MiB, three passes, four lanes) encrypts the keystore with XChaCha20-Poly1305. The role, the costs and the salt are authenticated with it. A keystore that names other costs is refused before any work.
- **Opening it.** `card`, `offer`, `accept`, `run`, `refund` and `reclaim` then need the same `--passphrase-file`. Without it they stop and say the keystore is sealed.

## 3. Offer and accept

The parties agree on what each gives. Then Alice writes the terms, and Bob his own limits, each from the same deal:

```sh
ptlc-swap terms  --give "2 ZNN"  --get "30 QSR" --rpc http://127.0.0.1:35997 > terms.json
ptlc-swap limits --give "30 QSR" --get "2 ZNN" > bob.limits
```

```sh
ptlc-swap offer --dir alice --peer bob.card --terms terms.json
ptlc-swap run   --dir alice --rpc http://127.0.0.1:35997 --mailbox mail &
ptlc-swap accept --dir bob --peer alice.card --expect bob.limits --mailbox mail
ptlc-swap run   --dir bob   --rpc http://127.0.0.1:35997 --mailbox mail
```

- `terms` and `limits` take any other token as `zts1...`, and ask the node of `--rpc` for its decimals. Every time in both files follows from these numbers:
  - `--start-within` (600 seconds) is how long Alice has, from now, until she has to fund. Bob has to accept before that.
  - `--confirm` (40) is how long a NoM send may take to be confirmed. Forty seconds suit a devnet. Where a peer could hold an Unlock back, half an hour or more leaves far fewer who can (`docs/SAFETY.md`, Known limitations).
  - `--btc-confirm` is the same for a Bitcoin transaction in v1b: 30 by default on regtest, and 7,200 on signet.
  - `--confirmations` (1) and `--bitcoin-confirmations` (2) say how many momentums or blocks confirm a send. The defaults of the two times above go by them: twenty seconds for each further momentum, since a branch that loses can take as many with it, and an hour for each block on signet. A public network can lose more of its newest blocks than a devnet, so choose more there.
- Both parties have to use the same numbers. Bob's limits then admit Alice's terms until she has to fund, and no others that cost him more or give him less time.
- `offer` validates the agreement and starts Alice's journal. Alice's `run` signs the Offer and delivers it to the directory mailbox.
- `accept` waits for an Offer that names exactly Bob's keys and the keys on Alice's card. It refuses an Offer outside Bob's limits and says which limit it breaks. Otherwise it starts Bob's journal.

### The two files

Both can also be written or changed by hand. In the terms, tokens are 20 hexadecimal digits, amounts are decimal strings in base units, and expiries are Unix seconds:

```json
{"profile": "v1a", "chain_id": 69, "genesis": "<genesis momentum hash>", "confirmations": 1,
 "long":  {"token": "14e66318c6318c6318c6", "amount": "200000000",  "expiry": 1796860360},
 "short": {"token": "04066318c6318c6318c6", "amount": "3000000000", "expiry": 1796860240},
 "timing": {"confirm": 40, "skew": 10, "alice_window": 90, "bob_window": 40}}
```

`confirm` is the time that a NoM send gets to be confirmed: at least ten seconds for each of the `confirmations`. The 40 seconds of `--confirm` suit a devnet, where every pillar is a peer of every node. A node hands a block only to its own peers. So where only a few of the pillars are peers of a party's node, a block can wait for many momentums, and `confirm` has to allow for that: with one pillar in four, 80 seconds at least (`docs/SAFETY.md`, Known limitations). The other times have to grow with it: `alice_window` has to be longer than `confirm + skew`. With a `confirm` of half an hour, `E_short` is at least an hour and a half after Alice funds the long leg, and Bob needs a `lock_at_most` and an `answer_at_least` to match.

Bob's limits are his own, from before any Offer arrives. They are measured against what the chain allows, not against what an honest Alice would do:
- **`receive`.** What Bob takes in, with the least amount.
- **`pay`.** What Bob funds, with the most.
- **`lock_at_most`.** The longest Bob's funds may stay locked if Alice never unlocks: seconds from `accept` until Bob may reclaim, at `E_short + skew`.
- **`answer_at_least`.** The least time from `E_short` to `E_long`. The contract accepts Alice's Unlock until `E_short`, whatever her own deadline says, so this is Bob's worst case for unlocking the long leg.
- **`confirmations_at_least`.** The least NoM confirmations the agreement requires.

`accept` also refuses an Offer once Bob's own time to fund it has passed.

v1b limits differ in four ways:
- `receive_sat` gives the satoshis Bob's claim pays him: the output less the fee.
- `fee_sat_at_least` and `fee_sat_at_most` bound the claim fee. The least keeps the claim relayable; the most limits what goes to miners. A claim has 161 vB and a refund 138, and some releases of Bitcoin Core relay nothing below 1 sat/vB by default (28.0 to 28.2, and 29.0). So ask for at least 161 where other people's nodes have to pass the claim on.
- `answer_at_least` runs from the NoM expiry `E` to the earliest time Alice's refund can become valid. That is the refund locktime `L` on regtest. On signet it is 7,200 seconds before `L`, since the median time past may run that far ahead of the clocks.
- `bitcoin_confirmations_at_least` gives the least depth of Alice's funding.

```json
{"profile": "v1a",
 "receive": {"token": "14e66318c6318c6318c6", "amount": "200000000"},
 "pay": {"token": "04066318c6318c6318c6", "amount": "3000000000"},
 "lock_at_most": 360, "answer_at_least": 120, "confirmations_at_least": 1}
```

### Over TCP

When the parties run on different hosts or containers, replace `--mailbox mail` with a listening address and the peer's address, in `accept` and in `run`:

```sh
ptlc-swap run    --dir alice --rpc http://127.0.0.1:35997 --listen 0.0.0.0:7701 --peer-address bob:7702 &
ptlc-swap accept --dir bob   --peer alice.card --expect bob.limits --listen 0.0.0.0:7702 --peer-address alice:7701
ptlc-swap run    --dir bob   --rpc http://127.0.0.1:35997 --listen 0.0.0.0:7702 --peer-address alice:7701
```

Each envelope travels as one JSON line. A message the peer cannot take yet stays queued and is sent on a later round. The signature on each envelope authenticates it, so the transport adds no authentication of its own.

When the peer's address is known, add `--accept-from IP` (several separated by commas) to `accept` and `run`. Connections from any other address are then closed unread, so a flood of them costs a round almost nothing.

## 4. What `run` does

`run` polls the node and the mailbox until the session requests nothing more and every payout is received. It prints each step, with the time in UTC. A line that would say the same again, such as why a step waits, is printed once a minute.

A NoM or Bitcoin node error fails only the action that needed that node. The round still runs the others, because each has its own deadline: a NoM outage must not hold up a Bitcoin claim, nor the other way round. `run` prints the error and tries again in the next round. A transport that cannot receive brings no message that round. The Bitcoin client reads its cookie again when a restarted `bitcoind` refuses the old one. A `bitcoind` that has stopped leaves no cookie file: that counts as a node error, not as a wrong option. Other errors stop `run`; a restart resumes from the journal.

The session decides with the local clock. Once a party has funds at stake, the time it goes by is at most `skew` ahead of the chain's: that of the newest momentum, and what has passed since the process saw it. Two NoM sends also wait for the chain's own clock, the frontier momentum's timestamp, because the contract judges each send by the momentum that confirms it:
- **Reclaim.** A Reclaim goes out only once the chain has reached the entry's expiry. A local clock that runs ahead therefore cannot send a Reclaim that the contract refuses. Bob holds back his Reclaim only for an Unlock that has the agreement's `confirmations`, from a momentum before the expiry. One he saw with fewer does not hold it back: the node may have dropped it. If it stands after all, the contract refuses the Reclaim. If the entry is still there `skew + confirm` after the expiry, he reclaims it in any case.
- **Alice's Unlock.** Alice's Unlock reveals `t`. It goes out only while the chain is still before her unlock deadline, including after a restart. A local clock that runs behind therefore cannot publish it too late. It also stays back once the local clock is past that deadline, since the node may be behind. Once her node has taken it, `t` is out: if a reorganization then drops the Unlock, she signs another one, until the chain reaches the expiry.

The same clock shows whether the NoM node follows its chain. While its newest momentum is more than `confirm + skew` older than the local clock, or more than five minutes plus `skew` if `confirm` is longer (a `skew` of more than a minute counts as one), a party sends no Create, no Bitcoin funding and no first Unlock, and Bob does not tell Alice of his entry. The note says that the node's newest momentum is too old, or how old it is. Check that the node has peers and is synced, and that the local clock is right. Claims and refunds still go out, and so does a Reclaim once the node has reached the expiry.

A node can follow the chain and still get no block into it: the peers that it hands a block to do not pass it on, so one of them has to be a pillar, and nothing shows which of them are. Alice therefore tries it before she locks bitcoin, and before she shows `t`, unless a momentum has taken a block of hers since `run` started and in the last ten minutes. `run` sends a block from her account to itself that moves nothing, notes `first a trial`, and goes on once a momentum has it, mostly after one or two. If that takes more than five minutes, or more than `confirm`, it sends another one. Leave room for that in `alice_window`. If three momentums have come and none has a block that the node holds, of a trial or of any send, `run` notes `no momentum has taken` it yet. Then connect the node to a pillar. Or stop `run` and start it again with the `--rpc` of another node: it signs the send again there.

Better, name more nodes from the start. With `--also-rpc URL,...`, `run` gives every block that waits to up to four more NoM nodes, so that one of all of them has to have a pillar for a peer. It asks them for their chain, and for the peer's Unlock if Bob's own node does not show it, and what it knows still comes from the node of `--rpc` alone. One that does not answer costs a few seconds a minute, and a note says so. One that is on another chain is an error at the start, or a note once the party has funds at stake. Choose nodes that do not depend on each other. On the devnet, one node is enough, since all are connected.

A reorganization can drop a send before it has the agreement's `confirmations`. The node then no longer holds the block, and publishing it again would not get it to the other nodes: go-zenon offers a block to a connected peer once. So `run` signs a new block for the same call and notes `replaced dropped`, with both hashes. At most one of the two can execute. If the old one turns up again, `run` says that the node holds it after all and goes on with it.

Momentums can also pass over a block, because others pay more. After three of them, or one for an Unlock whose `t` is out, `run` signs a block for the same call that pays more, twice as much if the account can, and notes `replaced waiting`, with both hashes. If it notes that the account cannot pay more for a send, fuse QSR for the account.

Before a party's first message, and again before it locks funds, `run` notes how many times the least price the party's NoM Unlock pays with the QSR fused for its account. With `--min-unlock-price N`, it goes no further until that is at least `N`, and notes how much fused QSR is enough. It also goes no further while plasma is so expensive that the Unlock could not pay twice its price, or for Bob's funds once, and says so: wait until the price has fallen, or fuse more QSR. `docs/SAFETY.md` says what `N` costs a peer who wants to hold the Unlock back (Known limitations). Bob has no NoM Unlock in v1b.

In v1b, a party also goes no further while its own Bitcoin node would refuse its claim or refund at the agreed fee, and no bump could make up for it. The fee can be below the node's relay floor or, for Bob's claim, which has a deadline, below the minimum of a mempool that is full. The note says from which fee on the node takes the spend, and what would help. With `--bump-feerate`, the party's wallet also has to be able to do all that a bump asks of it: to give a P2TR change address and to sign. If it is encrypted, Bob's has to stay unlocked until three hours after `L`, since Alice's refund opens only about an hour after it. Bob asks again before he tells Alice of his entry, since she would then unlock it. If his claim cannot go out by his deadline, he reclaims the entry.

A funder reports a leg as reclaimed only if the contract executed its Reclaim. The runtime reads this from the contract's receive block for the Reclaim: an executed Reclaim pays the funder, a refused one pays nothing. A Reclaim confirmed after the expiry can still lose to the peer's Unlock, if that Unlock was confirmed earlier and the contract received it first. The leg then counts as redeemed.

The timing rules come from the agreement:

| Rule | Value |
| --- | --- |
| Alice funds the long leg only before | `E_short - 2 * confirm - alice_window` |
| Bob funds the short leg only before | `E_short - confirm - alice_window` |
| Alice unlocks the short leg only before | `E_short - confirm - skew` |
| Alice signs another Unlock, if a reorganization drops one that was out, until | `E_short` |
| Each funder reclaims from | `expiry + skew` |
| Bob reclaims even if he saw an Unlock confirmed in time, once the entry is still there at | `E_short + skew + confirm` |
| Bob unlocks the long leg until | `E_long + skew`, or a minute after `E_long` if that is later |

### Where a session stands

`ptlc-swap status --dir <dir>` says where a party's session stands and what it does next. It only reads the journal, so it also works while `run` goes on:

```text
Bob: long left open, short open (agreement 6c1c...)
  run:  a process holds this session
  next: watches the short entry
  next: looks for the peer's Unlock of the short entry
  sent: Create of the short entry 5252..., confirmed
  time: Unlock of the long entry has to be confirmed before 2026-12-23 09:47:00 UTC (in 6 min 10 s)
  time: Reclaim of the short entry goes out from 2026-12-23 09:45:10 UTC on (in 4 min 20 s), if the entry is still there
```

- **`run`** says whether a process holds the session. Without one nothing goes on, but the times still pass: start `run` again (section 5).
- **`next`** is what the party does now.
- **`sent`** names each chain send that the party signed, with the hash that nodes and explorers show.
- **`time`** bounds each step that is left, by the rules above and the local clock.

In v1b, the long leg is the Bitcoin output and the short leg the NoM entry. `status` asks no node, so a chain may be further than it says. What holds a step up, such as a node that is down or too little plasma, only `run` prints.

## 5. Stop and restart

The journal `session-v1.journal` records every decision before the runtime acts on it. If `run` is stopped, even with `kill -9`, run it again with the same arguments. On restart, it:
- replays the journal;
- delivers every journaled message again;
- publishes every send again that it prepared and still needs: the exact bytes or, for a NoM send that the node does not hold, a new block for the same call.

A first start needs both nodes. Once this party has journaled a send, `run` also starts while one of them does not answer or is not ready, and says so. The missing node is checked each round and used once it passes.
- **Still goes out:** a claim, a refund or a Reclaim whose own chain can be reached, such as Bob's Bitcoin claim while his NoM node is down. A Bitcoin node that still builds its transaction index takes a claim, a refund or its bump too.
- **Waits for both nodes:** a Create and Alice's funding, which commit funds, and Bob's message that his entry is there, since Alice then unlocks it and he must be able to claim. This also holds for one journaled before the stop, and while a signet node is still downloading the chain. If the node comes back too late, Bob reclaims his entry. In v1a, whose only node is the NoM node, the same message waits for that one. A held message that was journaled goes out about a minute after the node is back and has caught up, at the latest. A new Unlock by Alice waits as well while a block or momentum she noted cannot be checked.
- **Stops `run`:** a node on a wrong chain, or a Bitcoin Core that is too old. Correct it before the deadline.

**A file that cannot be written,** as on a full disk, holds back what has to be journaled first. Once this party has journaled a send, `run` says so each minute, goes on with the rest, and writes again as soon as there is room. What is journaled already still goes out, such as a claim or an Unlock that the node has lost. Make room: no deadline waits for that. If the disk itself was away, such as an external one, start `run` again once it is back. Before the first send, `run` ends with the error, and so it does at any time if the journal is damaged or has reached its largest size.

`run` has to go on until the swap has ended. It ends with its terminal, and nothing starts it again after a reboot. So start it with `nohup` or in `tmux`, for example, or from a service that starts it again, and keep the computer awake.

**A newer engine.** To change to a newer version in the middle of a swap, stop `run`, replace the program, and start it again with the same arguments. It goes on from the journal of the older one. The peer need not change at the same time: on a devnet, the engine of 2026-12-28 (17e5ccd) settled swaps of both profiles with one of the day before (946b04a) on either side, and with a Bob who changed to it after his Create. Do not go back to an older version after that: it may not know what the newer one has written.

It signs a second block for a step only in place of one that no momentum of its node holds, and at most one block of a step can execute.

**One directory, one process, one swap.** What a party has locked is in its journal and nowhere else. So never go on from an older copy of the session directory, such as a backup, never run two copies of it, and make new keys with `keygen` for each swap.
- **A copy from before the lock** would lock the funds a second time, or end as if nothing had ever been locked. The peer could then take the first lock without this party's noticing. `run` therefore looks for a lock that the journal does not know: when it starts, before it locks and before it ends. If it finds one, it ends with an error that names the block or transaction.
- **What `run` finds** is a lock of this agreement. Of an earlier swap with the same keys it finds only what v1b has left in the account: a Create that is locked to the same point, and an Unlock that shows `t`. It looks at the account's last 129 blocks and the wallet's last 1,000 entries, as far as its own nodes and wallet show them. If the NoM node is behind, or the Bitcoin node or wallet does not answer, `run` waits ten minutes before it ends, and then says that nobody could look. A NoM node that does not answer at all keeps it going until it does.
- **A copy with the keys alone** must never be used for a new offer. `t` may be out, and `run` does not notice after a swap in v1a that the keys were in one.
- **Several swaps at once** need a directory and keys each, and better a NoM account each. With one account for all of them, their blocks wait for each other, and one may take the place of another that waits. On a devnet, three swaps and then six at once between the same two accounts all settled, with a few blocks signed again. With full momentums or close to a deadline, that costs time which a party may need. A peer cannot pay for two of them with one entry: its lock says which swap it is for.
- **Both parties need the same release** to begin a swap in v1a. Since the entries say which swap they are for, a new agreement has version 2, and an older engine does not know that. Nor does this one begin with an Offer of version 1. A v1a swap that is under way goes on with the version that it has.
- **Go on with the newest directory** if it still exists. The swap then ends as usual.
- **If it is lost, and the party is Bob,** he may have to answer Alice before anything comes back. `ptlc-swap adopt --dir BOB --rpc URL --entry ID` takes the entry that `run` has named for the session's own. Then start `run` at once.
  - **What it takes.** Any copy that has a journal will do, also one from before he knew anything of Alice's leg. He needs her message about that to answer, and she sends it again each minute while her `run` goes on. `run` says if it still waits for it, and until when it is of use: ask her to keep hers going. Until he has it, he does nothing that has her unlock his entry. In v1a he also has to see her leg on the chain first. If it never comes, the entry comes back after its expiry, or is lost if she had what she needs to take it. In v1b, he can answer for as long as she has not taken the bitcoin back. So `run` listens until three hours after the locktime, and for an hour at least. If it has ended and hers starts again after all, start his again too.
  - **What it checks.** The entry is just what this session would have locked, it has its confirmations, and he has not taken it back since. If he has, the command says so, and `reclaim` gets the tokens. If `reclaim` then says that the contract has no such entry any more, she was first: use `adopt` at once.
  - **Only if no newer copy exists.** Two copies that both know the lock can get in each other's way, and nothing notices.
  - **Afterwards** `run` may tell the end wrongly, as from any older copy: look at the account.
- **Otherwise,** the funds are locked until the expiry, and the peer may still take them. After that they come back by hand:
  - **NoM tokens.** `ptlc-swap reclaim --dir DIR --rpc URL --entry ID` takes an entry back once it has expired, and stays until the account has the tokens. A directory with only the keystore will do.
    - **The ID** is the hash of the block that made the entry, the account's `Create` call to the PTLC contract. `run` names it. Without a journal `run` does not start: then look at the account's blocks in an explorer, or ask a node with `ledger.getAccountBlocksByHeight`.
    - **Starting again.** The command keeps nothing between two starts, so run it again if it stops. It also gets what a Reclaim of other software was paid, as long as that is among the account's last 129 blocks.
    - **A block that waits.** The command pays twice what the node asks for, and no more later. If others fill the momentums, it waits for them. If one block waits for minutes otherwise, no pillar may be a peer of the node: try another `--rpc`.
    - **The newest directory turns up after all.** Once `reclaim` has said that the account has the tokens, do not start `run` from it: it takes that Reclaim for the peer's, and calls it a loss. If `reclaim` says that the entry is gone, start `run` at once. The peer may have taken it, and `run` can still get the other leg in time.
  - **Alice's bitcoin.** `ptlc-swap refund --dir ALICE --funding TXID` works from `L` on. It needs an older copy that has its journal, since the agreement is in there.
- **If its journal is damaged,** `run` refuses it, since it cannot know what came after the damage. `ptlc-swap repair --dir DIR` takes off everything from the damage on and keeps the damaged file beside it. The directory is an older copy then, and all that is said of those here holds for it.
  - **Start `run` at once** after that. As long as the lock is in what is left, the swap mostly goes on as if nothing had happened, and a Bob who is in time can still answer.
  - **If the lock is not in it,** `run` ends and names it. Bob goes on with `adopt`, as above. `reclaim` and `refund` take the lock back from the expiry on, unless the peer has taken it by then.
  - **It is not damaged** if `run` says that others may read it, or that another version of the engine wrote it. `repair` cuts nothing then, and `run` says what to do.
  - **Without a repair,** these two go on from the agreement at the beginning of the journal, if that can still be read, and say so. `refund` needs `--funding` if the journal does not name the funding before the damage.
- **A copy from after the lock** goes on with the lock that it knows. If another block has taken the place of its Create since, `run` ends as above. It is not safe all the same. It may name the end of a leg wrongly, call a swap lost that was not, or not end by itself, if a leg ended before: look at the account and the wallet then.

`run` ends with a failure if the peer took what the party had locked and the party did not take the peer's leg. That happens to a party that was away for too long, for example. `status` then has a line that begins with `loss:`. It has none if a Bob who used `adopt` has given up waiting for Alice's message: his session stays open, and another `run` listens again. If `run` says that Bob may have missed the peer's Unlock, stop it at once, and start it with the `--rpc` of another node. It names the time until which he can answer. With `--also-rpc`, `run` looks for the Unlock on those nodes by itself.

Once a session has ended, `ptlc-swap recheck --dir <dir> --rpc <url>`, plus the Bitcoin node options for v1b, checks that the blocks and momentums its runtime noted at the agreement's depth are still there. Run it once the session's `run` has stopped, since it opens the journal. It checks the nodes as `run` does, reads the chains, changes nothing, and fails if a deeper reorganization moved any of them or a node cannot tell.

## v1b: NoM to Bitcoin

v1b also needs Bitcoin Core 28.0 or later on regtest or signet with `-txindex=1`. The runtime refuses an older node, because its `submitpackage` does not take `maxfeerate`. The workflow uses 32.1, and each night runs the live tests on 28.0 too. Alice needs a wallet with mature coins; it funds the Bitcoin output.

1. **Keys.** Each `keygen` takes `--bitcoin-address`, a P2TR address of that party's wallet: `bcrt1p...` on regtest, `tb1p...` on signet. The card names a signet address's network, and `offer` and `accept` refuse a card whose address is for another network than the terms. Bob's address receives the claim, and Alice's receives the refund. The keystore also holds a fresh Bitcoin key for the output's leaves.
2. **Terms.** Alice gives the bitcoin, and her `terms` also asks the Bitcoin node which network it is on. The fee of the claim, or of the refund, comes out of the bitcoin: `--fee-sat`, 1,000 by default.

   ```sh
   ptlc-swap terms  --give "0.002 BTC" --get "25 QSR" --rpc http://127.0.0.1:35997 \
                    --bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie <datadir>/regtest/.cookie > terms.json
   ptlc-swap limits --give "25 QSR" --get "0.002 BTC" --bitcoin-network regtest > bob.limits
   ```

   How long a Bitcoin transaction takes depends on the network, so Bob's `limits` needs `--bitcoin-network regtest` or `signet`, his Bitcoin node, or `--btc-confirm`. It refuses to guess: with regtest's times, he would have a minute and a half to answer on signet. By hand, the terms name the v1b profile:

   ```json
   {"profile": "v1b", "chain_id": 69, "genesis": "<genesis momentum hash>", "confirmations": 1,
    "nom": {"token": "04066318c6318c6318c6", "amount": "2500000000", "expiry": 1796860240},
    "bitcoin": {"genesis": "<getblockhash 0>", "amount_sat": 200000, "locktime": 1796860360,
                "fee_sat": 1000, "confirmations": 2},
    "timing": {"confirm": 40, "skew": 10, "alice_window": 90, "btc_confirm": 30, "btc_window": 60}}
   ```

   `bitcoin.network` names the Bitcoin network. It is optional: `regtest`, the default, or `signet`. On signet, `locktime` must be at least 7,200 seconds plus `confirm` and `btc_window` after the NoM expiry. The agreement records the network. The runtime uses it to encode the funding address and to check the chain name that `getblockchaininfo` reports. On signet it also refuses to start while the node says it is in its initial block download, that is, while its newest block is more than a day old. A party that has already journaled a send starts anyway, with a note, so that its claim, refund or Reclaim still goes out.

   **Margins on signet.** The example's margins suit blocks every two seconds. Signet blocks come about every ten minutes, and the agreement checks do not ask whether the margins fit that. `btc_confirm` and `btc_window` each have to cover several blocks: with blocks at random every ten minutes on average, two of them take more than two hours less than once in 10,000 times. With `btc_confirm` and `btc_window` at 7,200 seconds, `locktime` is at least 14,400 seconds plus `confirm` after the NoM expiry. Alice chooses `btc_window`, so Bob sets the time he needs himself, in `answer_at_least`.

3. **Running.** `run` additionally takes `--bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie <datadir>/regtest/.cookie` (`<datadir>/signet/.cookie` on signet). A node on another host is reached over TLS: see "Remote nodes" below. Alice also passes `--bitcoin-wallet <name>`. Bob passes it too when he bumps his claim. Either party can bump its own spend (see below).

What the two parties do:

- **Alice funds.** She funds a two-leaf Taproot output with the NUMS internal key. The claim leaf needs Alice's and Bob's signatures. The refund leaf needs Alice's signature once the median time past exceeds `L`.
- **Alice offers the claim.** She sends Bob the funding transaction, the unsigned claim and her claim pre-signature, adapted with `T`.
- **Bob checks and funds.** He verifies all three and the funding depth. He then funds a NoM entry locked to `T` with `PointTypeSecp256k1Point`, payable to Alice.
- **Alice unlocks.** Her NoM Unlock publishes `t`.
- **Bob claims.** He completes Alice's pre-signature with `t`, adds his own signature and broadcasts the claim.
- **A party bumps a slow claim or refund.** Alice's pre-signature fixes the claim's fee, so Bob cannot replace the claim with a better-paying one. But the claim pays Bob's own output, and the refund pays Alice's. With `--bump-feerate SAT_PER_VB`:
  - If a party's claim or refund is still unconfirmed `--bump-after` seconds (600 by default) after it was prepared, its wallet spends the output with a child. The child pays enough to lift the transaction and the child together to that feerate. A transaction that pays as much alone gets none until a block has passed it over. The wait counts from the journaled preparation, so a restart does not begin it again.
  - A claim or refund the node refuses on its own, because its mempool is full, goes out with its child as one package (`submitpackage`), at the first step and without waiting `--bump-after`. The package pays at least what the node asks for at that moment. From Bitcoin Core 31.0 on, that also works for one below the node's relay floor.
  - Each step offers twice what has failed, and a new child replaces the last one. An offer has failed once it has stood for `--bump-after` seconds and a block has come that did not take the transaction. Without such a block, nothing says that the price was too low: an outage or a slow block makes no bump dearer. An offer that the node refuses has failed without a block.
  - Each round sends the claim or refund again, and right after it the child that the node holds. Bitcoin Core tells its peers of a transaction once, when it takes it or is asked to send it. A peer that connects later, or that lost its mempool, would otherwise know the claim or refund alone, at a price that no block takes.
  - A restart goes on from the child in the mempool. If the node has lost that child, the climb begins again at the first step.
  - **Near the deadline.** Alice's refund can be in the block after the one that takes the median time past over `L`: the sixth with a later time, about an hour after `L`. `run` counts the blocks that are left until then by their headers. Once they are too few for single doublings to reach `--bump-max-sat`, they share the way, and each block that passes the claim over raises the offer at once. Without such a block, the offer stands. The last block is offered all that Bob allows. Only a block that comes within seconds of the one before gives him no time to. Alice's refund has no deadline and never hurries.
  - On signet, a bump waits until the Bitcoin node can have caught up. A node that was stopped may still hold a claim in its mempool that the network has confirmed since, and a child would then pay its fee for nothing.
    - `run` watches the node from its start. A bump goes out once the watch has lasted five minutes and the newest block is less than an hour old, or has stayed the same for five minutes.
    - The watch begins again when the node gave no answer for more than five minutes, when the machine slept that long, or when its clock was set by that much.
    - So a restart delays a bump by about five minutes, or longer while the node is catching up. Once the node has been watched that long, a slow block delays none.
    - A node that finds no peer within five minutes is not told apart from one that has caught up. A child can then still pay for nothing, at most `--bump-max-sat`.
    - Keep `--poll` well below five minutes; it is 2 seconds by default. An absence between two rounds goes unnoticed, and a node that fails in every other round of a longer `--poll` never counts as caught up.
  - No step is below the node's `estimatesmartfee` for two blocks, or below what the node asks for now. Regtest has no estimate, so there the configured feerate applies.
  - **Choosing the settings.** Do not count on the estimate to follow a sudden spike; see the plan's item 3. The doubling is what climbs: after the first step, reaching a feerate `F` from `--bump-feerate f` takes `ceil(log2(F / f))` blocks that pass the transaction over, each at least `--bump-after` seconds after the last step. With 10 sat/vB, 100 sat/vB is reached after four such blocks, or about an hour with the defaults. Bob's claim has to be confirmed before Alice's refund can become valid: at `L` on regtest, and 7,200 seconds before `L` on signet. That climb and a block or two must fit in the time between Alice's Unlock and then. A shorter `--bump-after` costs little, since steps wait for blocks. Below a minute or two, a block may pass over a child that its miner had not seen yet.
  - A child pays at most `--bump-max-sat`, by default half the output. Nothing else bounds its fee, so set the most that a late claim is worth to you. If that is too little to lift the transaction over what it pays alone, no child is sent.
  - The wallet named by `--bitcoin-wallet` must hold the key of the party's output, and give P2TR change addresses. An encrypted one has to be unlocked: Bob's until three hours after `L`, so that a bump can be signed whenever his claim needs one (`walletpassphrase`), and Alice's when her refund needs a bump. The engine loads the wallet when the node has not, for example after the node was started again. An encrypted wallet is then locked, and the note says so.
  - The claim must be confirmed before the median time past exceeds `L`, which on signet can happen 7,200 seconds before `L` by the clocks. From then on, a refund that pays more than the claim and its child can replace them. The other way round costs more: a mempool also compares what is paid for each vbyte, and a refund without a child is half as large as the claim with one. So the claim needs about twice what such a refund pays. A slow refund costs Alice only time.
- **Refunds.** Bob reclaims his entry from `E + skew`. Alice refunds once the median time past exceeds `L`, if the output is still unspent.
- **Alice's wallet leaves the funding alone.** Bob's claim and her refund spend the funding by its txid. A funding that her wallet replaces, for example with `bumpfee`, ends the swap: nobody can take the new output but her, and `run` does not know it.
  - `run` notes which transaction took the funding's place, as far as the node has it in a block or in its mempool. After `L`, stop `run` and take the bitcoin back: `ptlc-swap refund --dir ALICE --funding TXID` with the Bitcoin node's options. That works for whatever amount the transaction locks in the swap. If it locks more than one output, the largest comes first; run the command again once that refund is in a block. `--fee-sat` sets another fee than the agreement's, also to replace a refund that waits.
  - Keep the session directory until the bitcoin is back or `run` says that none is locked. Only its keys can take it back.
  - The engine funds from segwit coins only, since anybody could change the txid of a transaction that spends a legacy one. If the wallet would choose such a coin, `run` says so and waits: move the coin to a segwit address, or lock it with `lockunspent`.
  - The wallet keeps the coins of the funding locked while it is out. One that fails before it is out gives them back. If the node does not answer to that and `run` ends, they stay locked until a restart of the node, or until `lockunspent` frees them; `run` says so.

Every Bitcoin transaction is built, reviewed against the agreement and journaled before it is broadcast. A bump's child is the exception: the wallet signs it, and the runtime checks that the signature changed neither its inputs nor its outputs and is a single key-path signature. It is not journaled, since a restart builds a new one from the journaled claim or refund.

A spend of the funding output counts once it is `bitcoin.confirmations` blocks deep. Until then both parties keep watching the output:
- **Removed by a reorganization.** If a reorganization removes a shallower spend, the party whose claim or refund it was publishes it again.
- **Which spend, and how deep.** The runtime finds the spending transaction among the newest `bitcoin.confirmations` blocks. It reports whether that transaction is the party's own claim or refund, and its depth.
  - A spend deeper than that is the party's own exactly when its own transaction is that deep.
  - It reads all of this between two reads of the best block hash, and tries again in the next round if a block arrived meanwhile.
  - Bob does not need to know the txid of Alice's refund, which her refund leaf lets her sign in any form.

| Rule | Value |
| --- | --- |
| Alice funds Bitcoin only before | `E - btc_confirm - confirm - alice_window` |
| Bob funds the NoM entry only before | `E - confirm - alice_window` |
| Alice unlocks only before | `E - confirm - skew` |
| Bob reclaims the entry from | `E + skew` |
| Alice refunds once | the median time past exceeds `L` |
| The agreement requires | `E + confirm + btc_window <= L` on regtest, `<= L - 7200` on signet |

## Continuous acceptance

`scripts/acceptance.sh demos|nom|bitcoin|live|crash|all` runs the acceptance suites:
- `demos` runs three demos on a fresh devnet: v1a over TCP, v1b over the mailbox, so both transports run end to end, and v1b again on a private signet.
- `nom` runs the ignored live tests that need only the devnet. Three of them split it, so this suite needs the `docker` command. Two others fill its momentums. Then it publishes random calls of the PTLC contract, right and wrong ones, and reads the whole chain through the model of go-zenon that the offline tests use (`src/runtime/tests/world/replayed.rs`).
- `bitcoin` runs those that also need Bitcoin. Before that, it holds the model of a Bitcoin node, which the offline tests use, against the `bitcoind` in the path (`src/runtime/tests/fake_node/compared.rs`).
- `live` runs `nom` and `bitcoin`.
- `crash` runs the kill harness for both profiles.
- `all` runs `demos`, `live` and `crash` in that order.

All but `demos` derive the funded devnet accounts and fuse plasma. `bitcoin` and `crash` then start their own regtest node.

The `Devnet acceptance` workflow runs this script on GitHub:
- **Nightly:** every suite, and `bitcoin` a second time on Bitcoin Core 28.0, the oldest release that v1b takes (`bitcoin-oldest`).
- **Weekly:** every suite on the tip of go-zenon's `dev` branch. The other runs use a pinned commit, so this shows early when a change there reaches the engine.
- **On demand:** the suite you choose, on the pinned go-zenon or on a commit or branch you name.
- **On a pull request that changes the engine, its live tests, the scripts or the workflow:** the demos.

There, the parts of `live` and `all` run side by side, each on a runner and a devnet of its own. One that fails can be run again without the others.

Each run builds the go-zenon devnet image at a pinned `dev` commit. It installs Bitcoin Core from a release archive whose SHA-256 is pinned, and uploads the logs.

Before they send anything, the demo and the suites compare the first momentum behind the RPC URL with the one in the devnet's container (`scripts/own-devnet.sh`). Another node may hold the port, and its chain is not theirs to write to. `PTLC_DEVNET_ELSEWHERE=1` skips that.

The script records each test binary's exit status beside its log. A suite passes only if every binary exited with 0, passed at least one test and failed none, so a binary that compiled to no tests does not count as a pass. `crash` asks for both profiles, and the harness refuses v1b without a Bitcoin node instead of skipping it. A reused `ACCEPTANCE_WORK` directory gets its regtest node started again.

## Live tests

`tests/devnet_nom.rs`, `tests/devnet_swap.rs`, `tests/devnet_crash.rs` and `tests/devnet_bitcoin.rs` are ignored integration tests against such a devnet. `devnet_bitcoin.rs` also needs regtest. See their module documentation for the environment variables they read. Each `devnet_swap.rs` scenario also checks the contract's receive order and confirming-momentum rule; see [the devnet assumptions](MVP_PLAN.md#devnet-assumptions).

Six `devnet_swap.rs` scenarios keep some of the devnet's five nodes apart and join them again. Each node gets routes that drop its packets to the others, set by a helper container in its network namespace, so the nodes themselves are unchanged. The scenario waits until every connection between them has ended. Three split the devnet in two:
- **A reorganization drops Alice's Unlock.** Her node keeps one of the three pillars. That pillar confirms the Unlock and is then paused, so the other side gets ahead. Once her deadline has passed, the sides are joined, and her side rolls its momentums back.
- **A deep reorganization takes both Creates away.** The parties' node keeps one pillar, which confirms both Creates as deep as agreed and is then paused. Alice's runtime stops before the sides are joined. Started again afterwards, it keeps her Unlock back.
- **Alice's node is cut off.** It keeps no pillar, so its newest momentum grows old, and she holds her Unlock until the sides are joined.

In the fourth, **no pillar is a peer of Alice's node**. It still follows the chain, through the node that is no pillar. Her trial gets into no momentum, and she keeps `t` until the nodes are joined. In the fifth, both parties give their blocks to that other node too (`--also-rpc`), and settle while their own one still has no pillar.

In the sixth, **Bob's node is cut off** from all others right after he has told Alice of his entry. He takes `t` from a node of `--also-rpc`, and gives his Unlock to it. A momentum has it while his own node still knows nothing of Alice's.

The routes and the pause end with the test, also when it fails. If a run is killed before that, start the devnet again.

Two others have a third account fill the momentums. Its blocks pay three times the price and leave no room for another call of the contract. Each full momentum raises the price of fused plasma by a tenth:
- **Once both legs are funded.** Alice's Unlock and Bob's are confirmed all the same, since they pay enough from the start.
- **From the first send on.** The momentums pass over each party's Create, which then pays more.

`tests/devnet_crash.rs` is the kill harness. It starts `run` with one of three test aids:
- `--abort-after-records N` aborts the process right after its N-th journal write;
- `--abort-after-prepared SEND`, for example `reclaim_short`, aborts it right after that send's bytes are journaled;
- `--abort-after-message KIND`, with `short_funded` or `nom_funded`, aborts it right after Bob journals that message, before it is delivered.

In each case the abort comes after a durable write and before the action that follows. The harness then starts `run` again and checks that every job still ends in settlement or in the expected refunds. With a regtest node configured, it runs the same jobs for v1b.

Each role is aborted once after each write `run` makes in a prompt settlement, and after two more as a margin or, for Bob in v1a, three: up to 15 in v1a, where Alice writes 13 and Bob 12, and up to 17 in v1b, where each role writes 15. A settlement that outlives one of its party's deadlines writes one more `Tick` for each, so a slow job can reach the last abort point. A full run then aborts that role later, one job at a time, until a job settles before its point. It fails if three more jobs still reach theirs, since no deadline explains those writes. In the refund job, Bob is aborted right after he journals his Reclaim, and Alice right after she journals her Reclaim or Bitcoin refund. In one more v1b job, Bob is aborted right after he journals his Bitcoin claim, before he broadcasts it, and runs again for 45 seconds with nothing behind his NoM node's address. His Bitcoin leg must be redeemed by then; only after that does he get his NoM node back. Two more jobs, one for each profile, abort Bob after he journals the message about his entry, and start him again without the node he needs to answer Alice's Unlock. The message must stay with him. In v1a he gets his NoM node back after 15 seconds, and both legs settle. In v1b his Bitcoin node stays away: he reclaims his entry on NoM and finishes, and Alice takes her refund. The in-memory models of both profiles crash each party after every write of a settlement, of a refund, and of a swap Bob never funds (`every_crash_point_still_*`, `every_v1b_crash_point_still_*`).

## Remote nodes

A build with the `tls` feature (`cargo build --release --features tls`) also takes `https://` node URLs. Each needs the SHA-256 digest of the node's certificate in DER form, computed where the certificate file is:

```sh
openssl x509 -in node-cert.pem -outform DER | shasum -a 256
```

Pass it as `--rpc-pin` for `--rpc`, or as `--bitcoin-rpc-pin` for `--bitcoin-rpc`. `--also-rpc-pin` takes one digest for each `https://` URL in `--also-rpc`, in their order, separated by commas. The client speaks TLS 1.3 only. It trusts that one certificate, whatever its issuer, host name or validity period. A node that speaks only plain HTTP can be put behind a TLS proxy.

- **Use a certificate that stays put.** Give the proxy a dedicated, long-lived self-signed certificate, and do not let it renew during a session. A renewed certificate, for instance from automatic ACME renewal, no longer matches the pin. Every node call then fails until `run` restarts with the new pin, while the swap's timelocks keep running.
- **Copy the Bitcoin cookie.** `--bitcoin-cookie` reads a local file. With a remote node it is a copy of the node's cookie, which `bitcoind` replaces each time it starts. Copy it again after the node restarts.
- **Host names are visible.** A URL with a DNS name sends that name in the clear in the handshake, as SNI. An IP address sends none.
