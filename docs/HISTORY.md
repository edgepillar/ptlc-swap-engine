# History

How the engine got here: its milestones, then the changes that later reviews led to. Pull requests hold the details. `docs/SAFETY.md` describes the engine as it is now.

The engine follows the MVP plan in `docs/MVP_PLAN.md`:

| Milestone | Delivered |
| --- | --- |
| M0 | Standard-library HTTP client, NoM ABI encoding, block signing and JSON-RPC client |
| M1 | Agreements, peer messages, the v1a state machines and a write-ahead session journal |
| M2 | Runtime, keystore, directory mailbox and the `ptlc-swap` command |
| M3 | v1b state machines and a Bitcoin Core client |
| M4 | A kill harness that aborts either party at every journal write of a settlement, and after its prepared refund |
| M5 | TCP transport and `make demo-v1a` / `make demo-v1b` |

Every milestone is accepted against an upstream go-zenon devnet. v1b is also accepted against Bitcoin Core regtest, and its demo runs on a private signet too.

After M5:
- a block pays with proof of work when its account's fused plasma falls short;
- v1b takes its Bitcoin network, regtest or signet, from the agreement;
- each live v1a scenario checks the PTLC contract's receive order and confirming-momentum rule, which the deadlines rely on.

After the Phase 2 review, the engine treats the counterparty as an adversary. Bob:
- finds an Unlock in any form any account sends, including a ProxyUnlock;
- funds only within limits he wrote beforehand.

Both parties:
- bump their own slow claim or refund with a child;
- count a Bitcoin spend, or a NoM entry's removal, only at the agreement's depth;
- hold every send that commits funds or reveals `t` once they see a deeper reorganization, also across restarts;
- can recheck, with `ptlc-swap recheck`, that what they relied on is still on both chains after the session ends.

Beyond that:
- v1b has a random-schedule model that includes reorganizations;
- a keystore can be sealed with a passphrase (Argon2id, XChaCha20-Poly1305);
- the TCP transport can accept only the peer's address;
- a build with the `tls` feature reaches remote nodes over TLS 1.3, trusting one pinned certificate;
- the CI demos run v1a over TCP and v1b over the mailbox.

Later reviews, of the command, the payouts, the node reads, the checks of peer input, block building and the CI, led to these changes. Both parties:
- send before they receive, so payouts from others cannot hold back a send, and receive their own proceeds before `run` ends;
- sign a new block at once when a reorganization has dropped one, and never while the node still holds it in a momentum. One in its pool is replaced only by a block that pays more;
- keep running a round's other actions while a NoM block cannot be paid for yet, search for proof of work at most 30 s a round, and time each prepared block from the start of its round;
- bring back a Create the node dropped once its entry's expiry has passed, so that the contract refunds it and the session ends;
- commit no funds and reveal no `t` while their NoM node's newest momentum is too old for a node that follows the chain.

When a reorganization drops a NoM send, publishing the same block again does not help: a go-zenon node offers a block to a connected peer once. The party signs a new block for the same call instead, and at most one of the two can execute. Alice does so for her Unlock until the entry's expiry, past her unlock deadline too, once Bob may have read `t` in it. Bob holds back his Reclaim only for an Unlock with the agreed confirmations, and not for good. The models of both profiles now also drop NoM sends in reorganizations, and a live test has the devnet drop such an Unlock.

Someone who fills the momentums decides what a block has to pay, and gets their fused plasma back. The engine used to pay twice the node's quote and then wait. Bob could so hold back Alice's Unlock, which has shown him `t`, until his entry expired, and end up with both legs. An Unlock now pays with nearly all the fused plasma of its account from the start, and with proof of work if that is less than twice the price. Once `t` is out, it goes out as soon as it pays the price, and pays more as its search for proof of work goes on. Any send that three full momentums pass over is replaced by one that pays more: twice as much if the account can, with proof of work where fused plasma falls short. For such an Unlock, one full momentum is enough. That makes the attack cost more and does not rule it out: `docs/SAFETY.md` says what a peer still needs to hold a send back. Two live tests fill the devnet's momentums.

Bob refuses a coinbase as Alice's funding, since its output matures only after 100 blocks. His claim and Alice's refund go out at the fee the agreement fixed, even above Bitcoin Core's default fee-rate ceiling, alone or in a package. A runtime needs Bitcoin Core 28.0 or later, whose `submitpackage` can lift that ceiling. A devnet run passes only if every test binary passed at least one test, and the workflow pulls its base images by pinned digest.

A review of v1b's Bitcoin side looked for ways in which a party that runs the engine unmodified loses its leg. It proved most of what it found against a small model of a Bitcoin node with a chain, a mempool and a wallet, which the tests now keep (`src/runtime/tests/fake_node/core.rs`):
- **Terms and cards.** New terms are refused if `confirm` is too short for the `confirmations`, or if a party's address is the swap's own output, from which no engine signs a spend. Once a party has locked funds, a step that it cannot build no longer ends its run and keeps it from its refund.
- **Bumps.** The climb of a bump counted the time since the claim was prepared, so it went on through an outage or a slow block, and the next child paid for steps that nobody had tried. A step now doubles only once a block has passed the spend over. Bob's steps grow when few blocks are left before Alice can refund.
- **Alice's funding.** Her wallet can replace the funding, and anybody could change the txid of one that spends a legacy coin. Bob's claim and her refund then spent an output that did not exist. She funds from segwit coins only, `run` says what took the funding's place, and `ptlc-swap refund` takes the bitcoin back by hand.

A second review, of those changes, found nine more flaws, three of which could still cost Bob the bitcoin near the locktime. The blocks that were left before Alice's refund were counted by their average time, so that the last one was often not offered all that he allowed. They are counted by their headers now. His wallet was asked to stay unlocked until the locktime, an hour before the refund opens. And a clock that was ahead or set back held the climb up. For Alice, `run` took the wallet's word for what had replaced her funding; now the node has to have it.

The random schedules drive the session machines with a model of the runtime, so what the runtime itself did was tested by hand-made cases and on a devnet. Now two real runtimes also run whole swaps in a simulated world (`src/runtime/tests/world.rs`). Its nodes hand blocks to their peers, change branches and price plasma as go-zenon does, and its time, randomness and faults all follow from a seed. It found two flaws, both in how a party receives its payout: `run` ended when a single momentum had the receive, which a short branch that loses takes away again, and a receive that was left in the party's own node alone was never signed again, so `run` did not end at all. Neither lost a payout, which stays in the account for any wallet to receive. No run that kept to the agreed margins left a party paying without being paid. v1b swaps run there too, with a Bitcoin node for each party, a miner whose blocks come at random, and a price for a place in them that goes up and down. They found nothing that costs a party its leg, only a note that read as if a claim had been lost right when a block had it.

All nodes of the parties had a pillar for a peer then. A go-zenon node hands a block only to its own peers, and they keep it to themselves, so a node without a pillar among them follows the chain and gets no block into it. A devnet shows the same. Once the simulated world had such nodes, Alice paid and got nothing in 9 of 1,500 v1b swaps: her Unlock had shown Bob `t`, and no momentum took it. She locked bitcoin and unlocked without having seen a single block of hers in the chain. Now she sees one before each of the two steps, and sends a block that moves nothing if there is no other. With that, no run ends so. What such a trial shows can be over a moment later, though, so a party can also give its blocks to more nodes than its own (`--also-rpc`).

A review of these changes found that the receive of a payout waited for good if it was built on a Reclaim that the session no longer wanted. It takes the place of that one now.

Another review asked which broken engines the simulated world lets through. There were eight, among them one that waits for half the agreed confirmations and one that locks funds twice. The world had been too kind: no branch that lost was longer than half of what the agreement allows for, nobody asked whether what a finished party relies on was final, and nothing went wrong while a claim or a refund waited. Now branches lose up to one momentum less than the agreed confirmations, also while every connection stays, slots stay empty, Alice's node can be cut off for long, and someone else can unlock Bob's entry seconds before it expires. A swap also fails if a party relies on something that could still be taken back, has other tokens than it should, shows `t` too late, gets its Unlock confirmed later than the terms promise, or pays far more than any block asked. Random swaps alone now notice every engine on a list of twelve broken ones. The harsher world also showed that a block that had to wait for long says nothing of the next one, which Alice's trials had to learn.

A party sent its claim or refund again each round, but not the child that lifts it. If the child reached no miner because its node had no peer when it took the child, or if a miner lost it, the miners had the claim or refund alone and took it into no block. While the party still had room to pay more, the next step made a new child. At `--bump-max-sat` there was none, and Bob could lose the bitcoin that way. One of 15,000 random swaps of the simulated world, made harsher, showed it. Two nodes of Bitcoin Core 32.1 behave the same. The child goes out again with its spend now.

A party whose Unlock no momentum ever took waited for the peer to reclaim its entry, and `run` went on for as long as the peer did not. The simulated world had to excuse such a run. Now the party ends by itself once a momentum from after the expiry is final and none up to it has the Unlock, and the world excuses it no more. Random swaps hardly ever get there, so a swap made for it does. A review showed that a chain that loses its newest momentums, right while a party judges its Unlock, could have hidden one that came in time. That is ruled out.

Both parties of the simulated world ran the engine, so only hand-made cases showed what it does with a peer who cheats. Now one of them can be a rogue (`src/runtime/tests/world/rogue.rs`). It runs no engine, sees every block and message at once and pays any price. It funds entries and outputs that differ from the agreement, gives pre-signatures that do not fit, says it wrong first and right later, puts two blocks in one place of its chain, spends its funding's coin again, lets someone else send its Unlock or a copy of its peer's, shows Unlocks that never get in, pays its peer with entries that nobody asked for, forges envelopes and waits until the last second. The engine has all the troubles of the world besides, and must not pay for nothing, lock funds twice, leave funds or a payout behind, or wait for ever.

The first rogue got nothing out of the engine. That is worth no more than the rogue is cunning, so engines that lack one defence each have to lose to it, and at first three of eighteen did not. It had spoiled its own trap when its entry expired too early, and let its coin be when a branch that lost had set it free. A review then asked what else it could not do, and found two flaws of the engine that way. Neither costs a party its leg:
- **A Bob who never ended.** He keeps eight Unlocks of his v1b entry in mind. An Alice who showed him eight that never got in, and had the entry taken before he saw it live, kept him waiting for the one that told him so. That one has a place now, whatever else there is.
- **A payout left too soon.** If someone else's copy of a party's Unlock took the entry, the party received the payout and could end before that receive was deep. After a restart it did not know of the receive at all. If a branch then lost, the payout stayed in the account until some wallet received it. The party now looks in its account's chain for such a receive before it ends.

The rogue still kept to the terms, and to chains that were on nobody's side. Now it can write the Offer itself, with margins and expiries at the edge of what Bob's limits let through. It can be a pillar that leaves out its peer's blocks, takes old ones that the peer has replaced, builds beside a momentum that has one, and keeps its own Unlock to itself until a momentum has it. It can mine up to a third of the Bitcoin blocks without its peer's transactions, or undo a block that has one. All block times can run two hours ahead, another funding of the same output can take the place of the first, and a claim can wait for a price that no block takes. Random swaps lost nothing to that either.

A review of this found a loss that no random swap had come to, since it needs three things at once. Bob's limits do not name `confirm` or `skew`, so Alice can write the least: ten seconds for each confirmation, and no `skew`. The engine took from these two how far behind a node may be, and forgot how long a block had waited each time the node seemed to be further behind. With one or two confirmations and a clock a few seconds ahead, a healthy node seems so in every slot. If a branch that lost then left Bob's Unlock in his own node alone, he never signed it again, and lost his leg. His Reclaim could wait for good in the same way. How far behind a node may be for this is a constant now, no matter what the terms say.

The same review kept the contract busy with calls that nobody needs. For each of them Bob asked his node once more in every round, until the contract's receive of it was deep. With 1,700 of them in the queue and a slow node, he answered 11 seconds before his time was over. The node shows the send with its receive, so he asks no more.

One of 30,000 random swaps then had an Unlock that was confirmed later than the terms promise. A branch that lost had taken Alice's Unlock, and the receive of its payout with it. She signed the Unlock again only once she had given the receive up, which takes three rounds, and her rounds were 55 seconds apart. An Unlock whose `t` is out waits for no receive any more.

A review of these fixes asked what else the numbers in the terms decide for Bob that his limits do not name. It found one more: he stopped answering at `E_long + skew` by his own clock. With no `skew` in the terms, a clock that is 18 seconds ahead took the last 18 seconds from him, and he lost his leg when his node came back 16 seconds before the end. He goes on for a minute after `E_long` at least now.

The offline tests stand on a small model of a Bitcoin node, and nobody had held that against a real one. Now the two get the same random claims, refunds, children, packages, blocks and lost branches, with many fees at the edge of a rule, and have to answer alike and hold the same transactions (`src/runtime/tests/fake_node/compared.rs`). The model differed from Bitcoin Core 32.1 in 191 of 600 swaps. It looked only at how much a replacement pays in all, not at what it pays for each vbyte, took packages whose child pays less than its parent, and refused what came back from a lost block for its price. It follows Core's rules now, those of 28.0 as well, and a third of the simulated world's nodes are of that release. The engine stood the stricter rules: 10,000 random v1b swaps, 4,000 of them with a rogue, lost nothing. One test had been too kind to Bob, though. It let his claim take the place of a refund that pays more for each vbyte.

The model of go-zenon in the simulated world has had the same test (`src/runtime/tests/world/replayed.rs`). On a devnet, 410 random calls of the PTLC contract, many of them wrong, and 48 rivals for the place of one were taken or refused as the model says. Then the devnet's whole chain went through the model. For each call the contract had paid what the model pays, and each momentum named the prices that the model computes, also while someone filled the momentums. No difference was left to fix. With any one of ten rules changed in the model, the replay fails.

Reading the contract for that showed two calls that the model did not have: a Create with a reclaim lock, and the Reclaim with a signature that such an entry asks for. A peer's entry can have such a lock, and the node's answer to the engine does not tell. The rogue uses both now, and entries that anyone with a witness can unlock. 2,000 random swaps lost nothing to that: the engine does not look at how a peer takes back what is its own.

A look at what others can write to a party found four flaws, three of them with the nodes of `--also-rpc`, which are trusted with nothing:
- **Words of a node.** `run` printed the reason that such a node gives for an error as it came, so the node could add a line that the swap is done, or fill the disk. It is a part of one line now, and a short one.
- **A start that a node can prevent.** One that says it is on another chain kept `run` from starting, also when a party started again with funds at stake. Now that only costs the node its blocks.
- **Slow refusals.** One that refuses a block in just under three seconds was asked again in every round, for each block. Its answers of a minute count together now.
- **Junk that counts.** A round takes 64 envelopes, and took them from anyone, so one address could keep the peer's messages waiting for as long as it liked. Only what the peer has signed for this swap counts now. No funds hung on that, but the swap did.

Random tests of such inputs are new too (`src/session/tests/hostile.rs`, and the rogue): Offers with any number in any field, messages that are well signed and garbled in both profiles, damaged envelopes, and any bytes for an HTTP response. In 200,000 tries, Bob took no Offer that leaves his limits or the order of the deadlines. The first version of the garbled messages was no test at all, which a broken engine showed: the peer goes by the first word on its leg, and the garbled one always came second.

A check of the locked crates against published advisories moved serde_json to 1.0.157: before it, a node's answer nested through serde_json's private RawValue key could overflow the stack. The live tests no longer use a devnet pillar's producing address, whose node sends blocks from it on its own, and `devnet-fuse` waits for the momentum after genesis, since a new devnet's nodes drop a block that acknowledges genesis.

The kill harness now aborts each v1b party at every journal write of a settlement. It used to stop at the 14th, so Bob's 15th and last write was never interrupted. When a slow settlement outlives a deadline and writes one more `Tick`, the harness now aborts that party later, and it fails if a few more jobs still do not reach the end of a settlement. The models of both profiles crash each party at every write of a settlement, of a refund, and of a swap Bob never funds.

Mutation sweeps break the engine's guards one at a time: the conditions of both session machines, the checks on Bitcoin input, a NoM entry against the agreement and the Unlock that reveals `t`, the runtime's rules, Bob's limits, the peer envelope with its signature and the form of each message it carries, the session journal, the keystore, secret files and the mailbox, the HTTP and TCP transports, the JSON spellings of hex and amounts, the fee bump, what a NoM send pays, the NoM and Bitcoin node clients with the parsers of a node's answers, and how the command binds an Offer to the cards. The tests caught about two in three of them at first, and none of the misses was a bug in a published engine. With the tests added since, they catch all but thirteen. Of those, nine change nothing an input can reach and one does not compile. The other three need what a test cannot set up: more source addresses than a test host has, a race between two system calls, or a disk that reads back other bytes than it was given. `docs/MUTATION.md` has the counts and results, what is left and why, and how to run the sweeps again.
