# Command reference

What `ptlc-swap` does in detail: the files it reads, what `run` sends and when, and what it does after a stop. To do a swap, begin with `docs/DEVNET_SWAP.md`. `ptlc-swap help` lists the commands and options.

## The terms and the limits

`terms` and `limits` make them from what each party gives and gets. They take any token other than ZNN and QSR as `zts1...`, and ask the node of `--rpc` for its decimals. Every time in both files follows from these numbers:
- `--start-within` (600 seconds) is how long Alice has, from now, until she has to fund. Bob has to accept before that.
- `--confirm` (40) is how long a NoM send may take to be confirmed. It is 20 at least.
- `--btc-confirm` is the same for a Bitcoin transaction in v1b: 30 by default on regtest, and 7,200 on signet.
- `--confirmations` (1) and `--bitcoin-confirmations` (2) say how many momentums or blocks confirm a send. The defaults of the two times above go by them: twenty seconds for each further momentum, since a branch that loses can take as many with it, and an hour for each block on signet. A public network can lose more of its newest blocks than a devnet, so choose more there.

With the same numbers on both sides, Bob's limits admit Alice's terms until she has to fund, and none in which he pays more, gets less, stays locked for longer or has less time to answer. `accept` compares nothing else: terms with a shorter `confirm` than his can still keep within his limits.

`offer` starts Alice's session, and her `run` signs the Offer and delivers it. It takes the keys of a directory once, and leaves the file `offered` beside them. `accept` waits for an Offer that names exactly Bob's keys and the keys on Alice's card. It refuses one outside Bob's limits, says which limit it breaks and shows it. Otherwise it starts Bob's session, and his `run` answers Alice. Both print the agreement on the standard output, with its number, and what it means on the standard error.

Both files can also be written or changed by hand. In the terms, tokens are 20 hexadecimal digits, amounts are decimal strings in base units, and expiries are Unix seconds:

```json
{"profile": "v1a", "chain_id": 69, "genesis": "<genesis momentum hash>", "confirmations": 1,
 "long":  {"token": "14e66318c6318c6318c6", "amount": "200000000",  "expiry": 1796860360},
 "short": {"token": "04066318c6318c6318c6", "amount": "3000000000", "expiry": 1796860240},
 "timing": {"confirm": 40, "skew": 10, "alice_window": 90, "bob_window": 40}}
```

`confirm` is the time that a NoM send gets to be confirmed. In a file that is written by hand, it is at least ten seconds for each of the `confirmations`. The 40 seconds of `--confirm` suit a devnet, where every pillar is a peer of every node. A node hands a block only to its own peers. So where only a few of the pillars are peers of a party's node, a block can wait for many momentums, and `confirm` has to allow for that: with one pillar in four, 80 seconds at least (`docs/SAFETY.md`, Known limitations). The other times have to grow with it: `alice_window` has to be longer than `confirm + skew`. With a `confirm` of half an hour, `E_short` is at least an hour and a half after Alice funds the long leg, and `terms` makes it two hours. Bob needs a `lock_at_most` and an `answer_at_least` to match.

Choose `alice_window` and `bob_window`, or a larger `--confirm`, so that a party without plasma can fund, or answer Alice's Unlock, even after a slow search for proof of work.

Bob's limits are his own, from before any Offer arrives. They are measured against what the chain allows, not against what an honest Alice would do:
- **`receive`.** What Bob takes in, with the least amount.
- **`pay`.** What Bob funds, with the most.
- **`lock_at_most`.** The longest Bob's funds may stay locked if Alice never unlocks: seconds from `accept` until Bob may reclaim, at `E_short + skew`.
- **`answer_at_least`.** The least time from `E_short` to `E_long`. The contract accepts Alice's Unlock until `E_short`, whatever her own deadline says, so this is Bob's worst case for unlocking the long leg.
- **`confirmations_at_least`.** The least NoM confirmations the agreement requires.

`accept` also refuses an Offer once Bob's own time to fund it has passed.

v1b limits differ in four ways:
- `receive_sat` gives the satoshis Bob's claim pays him: the output less the fee.
- `fee_sat_at_least` and `fee_sat_at_most` bound the claim fee. `limits` takes no more than its own `--fee-sat`. The least keeps the claim relayable; the most limits what goes to miners. A claim has 161 vB and a refund 138, and some releases of Bitcoin Core relay nothing below 1 sat/vB by default (28.0 to 28.2, and 29.0). So ask for at least 161 where other people's nodes have to pass the claim on.
- `answer_at_least` runs from the NoM expiry `E` to the earliest time Alice's refund can become valid. That is the refund locktime `L` on regtest. On signet it is 7,200 seconds before `L`, since the median time past may run that far ahead of the clocks.
- `bitcoin_confirmations_at_least` gives the least depth of Alice's funding.

```json
{"profile": "v1a",
 "receive": {"token": "14e66318c6318c6318c6", "amount": "200000000"},
 "pay": {"token": "04066318c6318c6318c6", "amount": "3000000000"},
 "lock_at_most": 780, "answer_at_least": 80, "confirmations_at_least": 1}
```

## The keystore

`keygen` creates the session directory with mode 0700 and writes `keys-v1.json` with mode 0600. The directory must not exist yet. `keygen` checks the seed file, the address and the passphrase first, so a `keygen` refused for its inputs creates no directory. The keystore holds:
- the account seed;
- a fresh identity key for peer messages;
- a fresh BIP340 lock key for the leg this party funds, from which the entry's own lock is made;
- for Alice only, the adaptor secret `t`;
- a fresh Bitcoin key for the output's leaves in v1b.

The card holds only the public half.

**The account** is for this session only: the runtime may replace every block of the account that waits for a momentum, also one that another program sent. The funder of each leg needs that leg's token there.

**Sealed keystore.** With `--passphrase-file P`, `keygen` writes `keys-sealed-v1.json` instead:
- **The passphrase.** It is the first line of `P`, at least 12 bytes. `P` must be a regular file only its owner can read.
- **Encryption.** A key derived with Argon2id (64 MiB, three passes, four lanes) encrypts the keystore with XChaCha20-Poly1305. The role, the costs and the salt are authenticated with it. A keystore that names other costs is refused before any work.
- **Opening it.** `card`, `offer`, `accept`, `run`, `balance`, `refund`, `reclaim`, `receive` and `adopt` then need the same `--passphrase-file`. Without it they stop and say the keystore is sealed. Nothing opens the keystore without the passphrase, so whoever loses it loses what the keys have locked.
- **The seed file.** `keygen` leaves it as it is, in plain text. Delete it, or keep it offline.

## What `run` does

`run` polls the node and the mailbox until the session requests nothing more and every payout is received. It prints each step, with the time in UTC. A line that would say the same again, such as why a step waits, is printed once a minute.

A NoM or Bitcoin node error fails only the action that needed that node. The round still runs the others, because each has its own deadline: a NoM outage must not hold up a Bitcoin claim, nor the other way round. `run` prints the error and tries again in the next round. A transport that cannot receive brings no message that round. The Bitcoin client reads its cookie again when a restarted `bitcoind` refuses the old one. A `bitcoind` that has stopped leaves no cookie file: that counts as a node error, not as a wrong option. Other errors stop `run`; a restart resumes from the journal.

**How a send pays.** With fused plasma, a block pays with that. Without it, the runtime searches for proof of work. A search takes a few seconds on a recent laptop and a minute or more on a small CI machine, and its time varies widely from block to block. A round searches for at most 30 s, so that the round's other actions, such as a Bitcoin claim, still run, and the next round searches again from a fresh random nonce. Each try succeeds with the same chance, so this costs no expected time. The runtime refuses a block that is ready only after its deadline. Once `t` is out, an Unlock does not wait for the next round's search: it goes out as soon as it pays the price, and the next rounds search on for more. An Unlock pays with nearly all the fused plasma of its account, which has it back once the Unlock is confirmed. The more QSR is fused for the account, the harder it is for a peer to hold the Unlock back by filling the momentums (`docs/SAFETY.md`, Known limitations). With less than about 80 fused QSR, an Unlock needs proof of work too, since it is to pay twice the least price.

The session decides with the local clock. Once a party has funds at stake, the time it goes by is at most `skew` ahead of the chain's: that of the newest momentum, and what has passed since the process saw it. Two NoM sends also wait for the chain's own clock, the frontier momentum's timestamp, because the contract judges each send by the momentum that confirms it:
- **Reclaim.** A Reclaim goes out only once the chain has reached the entry's expiry. A local clock that runs ahead therefore cannot send a Reclaim that the contract refuses. Bob holds back his Reclaim only for an Unlock that has the agreement's `confirmations`, from a momentum before the expiry. One he saw with fewer does not hold it back: the node may have dropped it. If it stands after all, the contract refuses the Reclaim. If the entry is still there `skew + confirm` after the expiry, he reclaims it in any case.
- **Alice's Unlock.** Alice's Unlock reveals `t`. It goes out only while the chain is still before her unlock deadline, including after a restart. A local clock that runs behind therefore cannot publish it too late. It also stays back once the local clock is past that deadline, since the node may be behind. Once her node has taken it, `t` is out: if a reorganization then drops the Unlock, she signs another one, until the chain reaches the expiry.

The same clock shows whether the NoM node follows its chain. While its newest momentum is more than `confirm + skew` older than the local clock, or more than five minutes plus `skew` if `confirm` is longer (a `skew` of more than a minute counts as one), a party sends no Create, no Bitcoin funding and no first Unlock, and Bob does not tell Alice of his entry. The note says that the node's newest momentum is too old, or from when it is. The same holds while the node's last twelve momentums took more than four minutes, twice as long as they should: it can be the node of a pillar that is on a branch of its own. Nothing that it confirms ends a leg then, and `run` says so. Check that the node has peers and is synced, and that the local clock is right. If the chain has only stood still for a while, this passes by itself within about two minutes of its going on. If it does not pass, start `run` with the `--rpc` of another node. Claims and refunds still go out, and so does a Reclaim once the node has reached the expiry.

A node can follow the chain and still get no block into it: the peers that it hands a block to do not pass it on, so one of them has to be a pillar, and nothing shows which of them are. Alice therefore tries it before she locks bitcoin, and before she shows `t`, unless a momentum has taken a block of hers since `run` started and in the last ten minutes. `run` sends a block from her account to itself that moves nothing, notes `first a trial`, and goes on once a momentum has it, mostly after one or two. If that takes more than five minutes, or more than `confirm`, it sends another one. Leave room for that in `alice_window`. If three momentums have come and none has a block that the node holds, of a trial or of any send, `run` notes `no momentum has taken` it yet. Then connect the node to a pillar. Or stop `run` and start it again with the `--rpc` of another node: it signs the send again there.

Better, name more nodes from the start. With `--also-rpc URL,...`, `run` gives every block that waits to up to four more NoM nodes, so that one of all of them has to have a pillar for a peer. It asks them for their chain, and for the peer's Unlock if Bob's own node does not show it, and what it knows still comes from the node of `--rpc` alone. One that does not answer costs a few seconds a minute, and a note says so. Every ten minutes `run` also asks each of them for its newest momentum. If that is too old, it notes `may be of no help now`, with the time of the momentum: such a node takes no block and shows no Unlock. If it falls behind later, the first to say so can be its own refusal of a block, `previous block is missing` or `points to missing momentum`. None of this holds anything up, so look for these notes before anything is locked, and name another node then. One that is on another chain is an error at the start, or a note once the party has funds at stake. Choose nodes that do not depend on each other. On the devnet, one node is enough, since all are connected.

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

## What `status` says

`ptlc-swap status --dir <dir>` says where a party's session stands and what it does next. It only reads the journal, so it also works while `run` goes on. The guide shows what it looks like.

- **`run`** says whether a process holds the session. Without one nothing goes on, but the times still pass. From the first lock on, it says `STOPPED, with funds at stake`, and the time after which the peer can have both legs.
- **The legs.** One's own is `open` from the moment at which its lock is signed. The peer's is `open` while the session watches it or takes it, and `not taken` while there is nothing to do for it.
- **`next`** is what the party does now.
- **`sent`** names each chain send that the party signed, with the hash that nodes and explorers show.
- **`peer`** names Alice's Bitcoin funding for Bob, once she has told him of it.
- **`time`** bounds each step that is left, by the rules above and the local clock.

In v1b, the long leg is the Bitcoin output and the short leg the NoM entry. `status` asks no node, so a chain may be further than it says. What holds a step up, such as a node that is down or too little plasma, only `run` prints. An older copy of a directory tells what it knows, which can be less than what happened.

`ptlc-swap agreement --dir <dir>` prints the agreement as `offer` or `accept` did. It reads the journal too, and only its beginning if the end is damaged. A party that has lost the directory and its copies may need it from the other: with her keys and that file, an Alice who gave bitcoin gets it back.

## What a restart does

The journal `session-v1.journal` records every decision before the runtime acts on it. If `run` is stopped, even with `kill -9`, run it again with the same arguments. On restart, it:
- replays the journal;
- delivers every journaled message again;
- publishes every send again that it prepared and still needs: the exact bytes or, for a NoM send that the node does not hold, a new block for the same call.

A first start needs both nodes. Once this party has journaled a send, `run` also starts while one of them does not answer or is not ready, and says so. The missing node is checked each round and used once it passes.
- **Still goes out:** a claim, a refund or a Reclaim whose own chain can be reached, such as Bob's Bitcoin claim while his NoM node is down. A Bitcoin node that still builds its transaction index takes a claim, a refund or its bump too.
- **Waits for both nodes:** a Create and Alice's funding, which commit funds, and Bob's message that his entry is there, since Alice then unlocks it and he must be able to claim. This also holds for one journaled before the stop, and while a signet node is still downloading the chain. If the node comes back too late, Bob reclaims his entry. In v1a, whose only node is the NoM node, the same message waits for that one. A held message that was journaled goes out in the next round once the node is back and has caught up. A new Unlock by Alice waits as well while a block or momentum she noted cannot be checked.
- **Stops `run`:** a node on a wrong chain, or a Bitcoin Core that is too old. Correct it before the deadline.

**A file that cannot be written,** as on a full disk, holds back what has to be journaled first. Once this party has journaled a send, `run` says so each minute, goes on with the rest, and writes again as soon as there is room. What is journaled already still goes out, such as a claim or an Unlock that the node has lost. Make room: no deadline waits for that. If the disk itself was away, such as an external one, start `run` again once it is back. Before the first send, `run` ends with the error, and so it does at any time if the journal is damaged or has reached its largest size.

`run` has to go on until the swap has ended. It ends with its terminal, and nothing starts it again after a reboot. So start it with `nohup` or in `tmux`, for example, or from a service that starts it again, and keep the computer awake.

**A newer engine.** To change to a newer version in the middle of a swap, stop `run`, replace the program, and start it again with the same arguments. It goes on from the journal of the older one. The peer need not change at the same time: on a devnet, the engine of 2026-12-28 (17e5ccd) settled swaps of both profiles with one of the day before (946b04a) on either side, and with a Bob who changed to it after his Create. The same was done over TCP with the engine that makes [calls](#over-tcp) and the last one before it (5f9980f). That one needs both addresses, and answers no calls, so the newer one says that it gets no answer, and gives its messages again each round. Do not go back to an older version after that: it may not know what the newer one has written.

It signs a second block for a step only in place of one that no momentum of its node holds, and at most one block of a step can execute.

## Older copies

What a party has locked is in its journal and nowhere else. So `run` must never go on from an older copy of the session directory while a newer one exists, and never from two copies at once. The guide says [how to come out of a lost directory](DEVNET_SWAP.md#a-lost-directory). This is what the commands do there.

- **A copy from before the lock** would lock the funds a second time, or end as if nothing had ever been locked. The peer could then take the first lock without this party's noticing. `run` therefore looks for a lock that the journal does not know: when it starts, before it locks and before it ends. If it finds one, it ends with an error that names the block or transaction.
- **What `run` finds** is a lock of this agreement. Of an earlier swap with the same keys it finds only what v1b has left in the account: a Create that is locked to the same point, and an Unlock that shows `t`. It looks at the account's last 129 blocks and the wallet's last 1,000 entries, as far as its own nodes and wallet show them. If the NoM node is behind, or the Bitcoin node or wallet does not answer, `run` waits ten minutes before it ends, and then says that nobody could look. A NoM node that does not answer at all keeps it going until it does.
- **A copy with the keys alone** has no agreement. Alice must never offer with it: `t` may be out, and `run` does not notice after a swap in v1a that the keys were in one. Bob can take the same Offer again with it, and `adopt` does that.
- **A copy from after the lock** goes on with the lock that it knows. If another block has taken the place of its Create since, `run` ends as above. It is not safe all the same. It may name the end of a leg wrongly, call a swap lost that was not, or not end by itself, if a leg ended before: look at the account and the wallet then.

**`backup`** copies the directory's files to a new one that only its owner can read, and opens the copy to see that it is whole. It refuses a name that is taken, a place inside the directory itself, a disk that does not keep who may read a file, and a directory without a journal. It does not copy the passphrase file, without which a copy with sealed keys is of no use, and says so. While `run` goes on, the copy is an older one a moment later, so it belongs right after `offer` or `accept`. A copy made with `cp -Rp` is as good, if it is one.

**`balance`** says what the session's account has, what is on its way to it, and what its last 129 blocks have locked that is still there. What the contract has paid it and what others have sent it are apart, since `run` and `receive` take in only the first. With `--address` in place of `--dir`, it says all but the locks of any account, for example once the directory is gone. If the node's newest momentum is more than six minutes old, or its last ones came too slowly, it says that too: what the node does not show can be there all the same.

**`adopt`** takes Bob's lock for the session's own. It looks for the very Create that the session would have made among the account's last 129 blocks, or takes the one that `--entry` names, and waits until that has its confirmations, for three minutes or as long as `--wait` says. A node that is behind can show a lock, and not that there is none, so it waits for that too.
- **With the keys alone,** it takes Alice's Offer again first, for which it needs what `accept` had. Bob's time to fund may be over by then. It starts a session only once it has found his lock. If the Offer is another one than the one that he had funded, it finds none, since the entry says which agreement it is for. In v1b it does not: then he compares the number of the agreement with the one in what `accept` printed the first time.
- **What it takes.** Any copy that has a journal will do, also one from before Bob knew anything of Alice's leg. He needs her message about that to answer, and she sends it again each minute while her `run` goes on. `run` says if it still waits for it, and until when it is of use. Until he has it, he does nothing that has her unlock his entry. In v1a he also has to see her leg on the chain first. If it never comes, the entry comes back after its expiry, or is lost if she had what she needs to take it. In v1b, he can answer for as long as she has not taken the bitcoin back. So `run` listens until three hours after the locktime, and for an hour at least. If it has ended and hers starts again after all, he starts his again too.
- **Which copy it is.** If the account has locked for another swap since, this copy is of an earlier one than the newest, and the command refuses it. It names both locks. With `--entry`, he can go on with the earlier one all the same.
- **What it checks.** The entry is just what this session would have locked, it has its confirmations, and he has not taken it back since. If he has, the command says so, and `reclaim` gets the tokens. If `reclaim` then says that the contract has no such entry any more, she was first: use `adopt` at once.
- **Only if no newer copy exists.** Two copies that both know the lock can get in each other's way, and nothing notices.

**`receive`** takes in what the contract has paid the account and it has not received: what an Unlock of a lost session took, for example. It leaves alone what others have sent. It stays until six momentums are on top, or as many as the agreement asks for if there is a journal and that is more. If a reorganization takes back a payment that it had received, it ends with an error and says so, unless the contract has paid the same Unlock again and that is received. `run` does the same for its own session, so the two do not go on at once.
- **When it is done.** An Unlock pays only once the contract has received it. So the command waits until the contract has come to each call among the account's last 129 blocks. If nothing came in, it says so: an earlier start may have received it, the directory can be the copy of another swap, with another account, and the node may not have heard of the payment. It names the account at the start.
- **What it does not take for an answer.** With a journal, the node has to be on the agreement's chain. What the node shows is received in any case. But the command is not done while the newest momentum is older than the agreement allows, or than six minutes without a journal, or while the last ones came too slowly: the node can be behind or on a branch of its own, and not know of a payment. A clock that is ahead looks the same.
- **Many sends.** A node lists the 10,000 sends that wait for an account and no more, in no order. The command also asks what the contract made of the account's own last calls, so a payment behind all those is found. If the list ends before all sends, and nothing else is left to do, it says that instead of being done.
- **An error.** What the node answers for one payment does not hold up the others. The command tries again for a quarter of an hour, and then says what the node did not tell.

**`reclaim`** takes an entry back once it has expired, and stays until the account has the tokens. Before the expiry it waits. It leaves the journal to `adopt` and `run` until it has sent something. A directory with only the keystore will do.
- **Which one.** Without `--entry`, it looks for what the account's last 129 blocks have locked and the contract still has, or has paid back and the account has not received. It names the account at the start: with an account for each swap, the copy of another one has nothing locked, and nothing else tells that it is the wrong one. With a journal, it takes only the lock of that agreement. With the keys alone, it takes what there is if that is one entry, and lists them if there are more: then `--entry` names one. An entry of another swap that goes on is not to be taken: that `run` takes it back by itself, and would call this a loss.
- **Starting again.** The command keeps nothing between two starts, so run it again if it stops. It also gets what a Reclaim of other software was paid, as long as that is among the account's last 129 blocks.
- **A block that waits.** The command pays twice what the node asks for, and no more later. If others fill the momentums, it waits for them. If one block waits for minutes otherwise, no pillar may be a peer of the node: try another `--rpc`.
- **The newest directory turns up after all.** Once `reclaim` has said that the account has the tokens, do not start `run` from it: it takes that Reclaim for the peer's, and calls it a loss. If `reclaim` says that the entry is gone, start `run` at once. The peer may have taken it, and `run` can still get the other leg in time.

**`refund`** takes Alice's bitcoin back from `L` on. It needs the agreement: from a journal, or from its beginning if the rest is damaged, or else from a file. The agreement that `offer` and `accept` print will do, as `--terms` alone, and Bob has it too. All that it has of Alice has to be from the keys in `--dir`, and its number has to fit. It does not decide the fee: that is `--fee-sat`, or 1,000 sat. The files of her offer, `--terms` and `--peer`, do as well. If the journal does not name the funding, the wallet of `--bitcoin-wallet` does, among its last 1,000 entries, or `--funding`. If the wallet has paid more than once, each call takes the newest payment that is unspent.

**`repair`** takes off everything from the first damage in a journal on, and keeps the damaged file beside it. The directory is an older copy then.
- As long as the lock is in what is left, the swap mostly goes on as if nothing had happened, and a Bob who is in time can still answer. If it is not, `run` ends and names it.
- **It is not damaged** if `run` says that others may read it, or that another version of the engine wrote it. `repair` cuts nothing then, and `run` says what to do.

## Several swaps, and versions

- **Several swaps at once** need a directory and keys each, and better a NoM account each. With one account for all of them, their blocks wait for each other, and one may take the place of another that waits. On a devnet, three swaps and then six at once between the same two accounts all settled, with a few blocks signed again. With full momentums or close to a deadline, that costs time which a party may need. A peer cannot pay for two of them with one entry: its lock says which swap it is for.
- **Both parties need the same release** to begin a swap in v1a. Since the entries say which swap they are for, a new agreement has version 2, and an older engine does not know that. Nor does this one begin with an Offer of version 1. A v1a swap that is under way goes on with the version that it has.

## How `run` ends, and `recheck`

`run` ends with a failure if the peer took what the party had locked and the party did not take the peer's leg. That happens to a party that was away for too long, for example. `status` then has a line that begins with `loss:`. It has none if a Bob who used `adopt` has given up waiting for Alice's message: his session stays open, and another `run` listens again. If `run` says that Bob may have missed the peer's Unlock, stop it at once, and start it with the `--rpc` of another node. It names the time until which he can answer. With `--also-rpc`, `run` looks for the Unlock on those nodes by itself.

`recheck`, with the nodes of `run`, checks that the blocks and momentums its runtime noted at the agreement's depth are still there. Run it once the session's `run` has stopped, since it opens the journal. It checks the nodes as `run` does, reads the chains, changes nothing, and fails if a deeper reorganization moved any of them or a node cannot tell. Before the swap is over, it says so, since `run` may still note more.

## Swaps for bitcoin (v1b)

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

3. **Running.** `run` additionally takes `--bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie <datadir>/regtest/.cookie` (`<datadir>/signet/.cookie` on signet). A node on another host is reached over TLS: see "Remote nodes" below. Alice also passes `--bitcoin-wallet <name>`, without which `run` does not begin. Bob passes it too when he bumps his claim. Either party can bump its own spend (see below).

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
  - `run` notes which transaction took the funding's place, as far as the node has it in a block or in its mempool. After `L`, stop `run` and take the bitcoin back: `ptlc-swap refund --dir ALICE --funding TXID` with the options of the Bitcoin node and of her wallet. That works for whatever amount the transaction locks in the swap. If it locks more than one output, the largest comes first; run the command again once that refund is in a block. `--fee-sat` sets another fee than the agreement's, also to replace a refund that waits.
  - The refund goes to the address in the agreement, which is the one that she gave `keygen`. `refund` sends nothing before the wallet of `--bitcoin-wallet` has said that it has that address, since the wallet that had it may be lost, and a refund has no deadline. `--to` names another P2TR address, or the same one if it is in another wallet of hers, and then no wallet is asked. Only her signature decides where a refund goes, so Bob has no say in it.
  - `run` always takes the address in the agreement. It does not learn of a refund with `--to`, and can send one of its own if its node does not have that. So `--to` leaves the file `refunded-to` in the directory, with the address. Where that is, `run` does not start, and `status` says so. A copy from before does not have it. A refund by hand that differs from its own, in the address or the fee, it takes for a claim of Bob's, and calls that a loss.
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

## Over TCP

When the parties run on different hosts or containers, one of them listens, and the other has its address. Replace `--mailbox mail` with that, in `accept`, `run` and `adopt`. It does not matter who of them listens:

```sh
ptlc-swap run    --dir alice --rpc http://127.0.0.1:35997 --listen 0.0.0.0:7701 &
ptlc-swap accept --dir bob   --peer alice.card --expect bob.limits --peer-address alice:7701
ptlc-swap run    --dir bob   --rpc http://127.0.0.1:35997 --peer-address alice:7701
```

- **The one who has the address calls.** It connects, gives its messages, and gets those of the other over the same connection. There is always one such call open, so a message takes a few seconds in either direction. If the connection is lost without a word, the next call goes out after 20 seconds, and after an address that cannot be reached, 15.
- **The one who listens answers only the peer.** A call is signed with the caller's identity. Whoever else connects gets nothing, and learns nothing about the swap.
- **Nothing gets lost in between.** Each keeps a message until the other has said that it has it. If a tunnel takes a connection for a party that is not there, the caller notices, and says so. If a swap ends while the other may still need a message, `run` waits for that for up to 30 seconds.
- **Both can do both,** each with `--listen` and with the other's address as `--peer-address`. Then one connection is enough to go on if the other cannot be made.

Each envelope travels as one JSON line. A message the peer cannot take yet stays queued and is sent on a later round. The signature on each envelope authenticates it, so the transport adds no authentication of its own. It does not encrypt either: whoever can read along learns who swaps what with whom. Through `ssh -L` or a VPN, nobody can: see [On two machines](DEVNET_SWAP.md#on-two-machines).

When the address from which the peer connects is known, add `--accept-from IP` (several separated by commas) to `--listen`. Connections from any other address are then closed unread, so a flood of them costs a round almost nothing.

## Remote nodes

A build with the `tls` feature (`cargo build --release --features tls`) also takes `https://` node URLs. Each needs the SHA-256 digest of the node's certificate in DER form, computed where the certificate file is:

```sh
openssl x509 -in node-cert.pem -outform DER | shasum -a 256
```

Pass it as `--rpc-pin` for `--rpc`, or as `--bitcoin-rpc-pin` for `--bitcoin-rpc`. `--also-rpc-pin` takes one digest for each `https://` URL in `--also-rpc`, in their order, separated by commas. The client speaks TLS 1.3 only. It trusts that one certificate, whatever its issuer, host name or validity period. A node that speaks only plain HTTP can be put behind a TLS proxy.

- **Use a certificate that stays put.** Give the proxy a dedicated, long-lived self-signed certificate, and do not let it renew during a session. A renewed certificate, for instance from automatic ACME renewal, no longer matches the pin. Every node call then fails until `run` restarts with the new pin, while the swap's timelocks keep running.
- **Copy the Bitcoin cookie.** `--bitcoin-cookie` reads a local file. With a remote node it is a copy of the node's cookie, which `bitcoind` replaces each time it starts. Copy it again after the node restarts.
- **Host names are visible.** A URL with a DNS name sends that name in the clear in the handshake, as SNI. An IP address sends none.
