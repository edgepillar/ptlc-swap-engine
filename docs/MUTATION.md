# Mutation sweeps

A mutation sweep breaks one guard at a time and asks whether a test notices. It ran over the checks that keep funds safe and the inputs a peer or a node controls. Each mutant replaces one exact piece of source text, such as a comparison, a bound or a whole check.

A caught mutant shows only that some test depends on the line it changed. It is no evidence that the protocol is secure: see `docs/SAFETY.md` for what the engine relies on.

## Running a sweep

`scripts/mutants.py` runs one list from `scripts/mutants/`:

```bash
CARGO_TOOLCHAIN=+1.100.0 python3 scripts/mutants.py scripts/mutants/http.json
```

For each mutant it:
1. applies the change;
2. runs `cargo test -q --offline` with each of the list's stages in turn, until one fails;
3. restores the file;
4. prints whether the mutant was caught, and by which tests, or survived.

A list's first stage runs the tests nearest the code, and the last runs the whole library. Give mutant ids after the list to run only those. A list can name variables that its tests need, such as the number of random swaps.

The mutants that no test can catch have `left` in their list, and [What is left](#what-is-left) says why. The script fails if any other mutant is not caught, or if one of these is.

The script refuses to run in a working tree with changes, so a restore never overwrites work. A mutant whose text no longer occurs exactly once is skipped. `python3 scripts/mutants.py --check` names such mutants without building anything, and offline CI runs it, so a change to the code has to update the lists with it. It was added after #145 and #147 had left two mutants (RG22 and T4) without their text; both were rewritten for the new code and are caught.

The check does not say whether a test still notices each mutant. Only a new run of the lists does, and all of them take many hours. The workflow `mutants.yml` runs them in 20 parts, weekly if `main` has changed since, and on demand. `python3 scripts/mutants.py --all 3/20` runs the third part.

## Results

| List | Area | Mutants | Caught at first | Caught now | Left | Tests added in |
| --- | --- | --- | --- | --- | --- | --- |
| `session` | Funding, unlock and refund conditions of both session machines; when an Unlock is too late for good, until when Bob answers, and which one tells how an entry ended; the agreement's rules; an Unlock that Bob's node does not show | 75 | 65 | 75 | 0 | #127, #185, #186, #189, #193, #243, #244 |
| `bitcoin` | Alice's funding transaction and proof, the claim template, the reviews of the engine's own claim and refund | 29 | 22 | 27 | 2 | #129 |
| `runtime` | Chain-clock rules, confirmation depths, the reclaim verdict, key matching, node checks, a node that is down or behind, an Unlock the node dropped or no momentum took, the funding lookup, the sends that the contract's receives are shown with, one of two searches for an Unlock that fails | 164 | 137 | 163 | 1 | #130, #180, #185, #188, #193, #223, #243, #244, #245 |
| `entries` | A NoM entry against the agreement; the Unlock that reveals `t` | 23 | 12 | 22 | 1 | #131 |
| `limits` | Bob's limits; the peer envelope | 10 | 7 | 9 | 1 | #132 |
| `files` | Secret files, the Bitcoin cookie, the mailbox | 16 | 9 | 14 | 2 | #133 |
| `http` | Reading a node's response; URL and header rules | 26 | 17 | 26 | 0 | #134 |
| `tcp` | The TCP transport's limits and allow list, which envelopes count, who is answered, what counts as delivered, and Bob's message that waits for his nodes | 59 | 50 | 58 | 1 | #135, #192, #230 |
| `nom` | The NoM client's reading of a node's answers, block templates, the parsers of hex, Bech32 and amount fields, the Unlock decoder, the runtime's reading of an Unlock, and what an account has | 54 | 36 | 53 | 1 | #137, #231, #232 |
| `cli` | How `ptlc-swap` binds an Offer to the cards; its options and the TCP allow list; the terms and limits that it writes; that it offers keys once, what it tells the party that begins a session, and which entry it takes back; how `run` ends after a loss; its copy of a directory and where that may go, what it says of an account or tells a party whose lock is gone, and what a refund goes by, and what `run` does after one | 92 | 73 | 92 | 0 | #138, #173, #193, #200, #227, #231, #232, #233, #235, #236 |
| `peer` | The peer envelope's checks on opening and what its signature covers | 11 | 6 | 11 | 0 | #139 |
| `btcnode` | The Bitcoin node client: its answers, reading the cookie again, the verdict on a noted block, packages and wallet signatures | 27 | 7 | 26 | 1 | #140 |
| `bump` | The fee bump: its steps, the child's fee within the cap and the dust limit, reading a child, the node's estimate, the watch on a node that may be catching up, and the child that goes out again | 26 | 21 | 26 | 0 | #141, #183 |
| `wire` | The JSON spellings of agreements, messages and journal records: hex and decimal amounts | 6 | 4 | 5 | 1 | #142 |
| `journal` | The session journal: its header and frames, its size limits, its privacy, and how it writes | 17 | 7 | 15 | 2 | #143, #243, #244 |
| `keystore` | The keystore: a key file's version and spelling, sealed and plain keystores, and the shortest passphrase | 6 | 4 | 6 | 0 | #144 |
| `message` | The canonical form of each peer message body, which the envelope's signature covers, and each body's JSON spelling | 19 | 4 | 19 | 0 | #148, #226 |
| `network` | The Bitcoin network an agreement names: signet's clock lead, the network of each party's address, and a node still downloading the chain | 12 | 11 | 12 | 0 | #152 |
| `outbid` | What a send pays: the plasma of an Unlock, also when a search for its proof of work ends early, and the bid for a send that momentums pass over, with its arithmetic, its place in the account's chain, the momentum it acknowledges and the cases without a bid; when the next momentum is due, and that a further bid, its search and a replacement for a dropped block go by that, each with another aim; how long an urgent Unlock waits for one; the order of an Unlock and a Reclaim; what an Unlock can pay before a party commits | 130 | 122 | 130 | 0 | #156, #161, #187, #240, #245 |
| `status` | What `ptlc-swap status` tells: which step comes next and by when, what is confirmed, the dates, whether a process holds the session and what it means if none does, and a loss | 33 | 29 | 33 | 0 | #168, #193, #227, #235, #236, #245 |
| `relay` | Whether a party's Bitcoin claim or refund could enter its node's mempool, asked before the party commits: the node's floor and minimum, what a bump can lift and pay, and each way to a commitment | 20 | 19 | 20 | 0 | #171 |
| `terms` | New terms that would trap a party, Alice's trial of her later steps before she funds, and which errors end a run with funds at stake | 9 | 9 | 9 | 0 | #174 |
| `climb` | When a bump takes its next step and how large that is, also after a restart, with few blocks left and for an offer that the node refuses; how many blocks are left before a refund; what the wallet has to be able to do | 50 | 49 | 50 | 0 | #175, #177, #200 |
| `funding` | Alice's funding: which coins it may spend, when the wallet gets them back, what took its place, a refund by hand and where it goes, and a dropped spend while the node has no index | 42 | 40 | 42 | 0 | #176, #177, #199, #236 |
| `receive` | The receive of a payout: when it is signed again and what it pays then, until when the process stays for it or for a list of what waits, and what does not wait for it | 19 | 18 | 19 | 0 | #179, #181, #186, #188, #194, #245 |
| `trial` | Whether a block of Alice's got into the chain before she locks bitcoin and before she shows `t`, her trials, and what `run` says of a block that no momentum takes | 24 | 23 | 24 | 0 | #181, #200 |
| `spread` | The further NoM nodes that get a party's blocks: what they get and when, a node on another chain, also with funds at stake, and one that is slow, does not answer, refuses or does not follow the chain; how what a node or a peer's card says is shown | 26 | 26 | 26 | 0 | #182, #192, #234 |
| `world` | Whether random swaps of the simulated world, and nothing else, notice a broken engine | 14 | 5 | 14 | 0 | #184, #243 |
| `rogue` | Whether random swaps with a peer who cheats, and nothing else, notice an engine without one of its defences: a field of the peer's entry, its pre-signature, an Unlock that someone else sent, the depth of the bitcoin, how long Bob looks for `t`, the wait for a payout that someone else got, Bob's limits on the time to answer and on the confirmations in v1a, a refund that takes the place of a claim that waits, a climb that waits for blocks, or a reading of pre-signatures that no garbled one ends | 24 | 17 | 24 | 0 | #186, #187, #190, #192 |
| `seek` | Bob's search for an Unlock that his own node does not show: when he asks the further nodes and goes back, what counts of what they say, what he reads and until when, and whether a party has lost | 22 | 22 | 22 | 0 | #193, #194, #200, #245 |
| `hang` | A node that takes every call and answers none: when one counts as such, for how long, and what it costs | 16 | 15 | 16 | 0 | #199 |
| `recovery` | What a party does that has lost its newest session directory: the look for a lock that the journal does not know, finding what it has locked, taking an entry or the bitcoin back by hand, adopting a Create and not that of an older swap, receiving by hand what an Unlock has paid and when that is all, and the repair of a damaged journal | 124 | 94 | 124 | 0 | #221, #227, #230, #231, #232, #235 |
| `time` | What time the session goes by when the party's clock is wrong, and a disk that is full | 25 | 21 | 25 | 0 | #221, #245 |
| `base` | What the other checks stand on: which files and directories count as private, the pinned certificate of a node, the addresses of a name, the scripts of the Bitcoin output, and both signatures of a claim | 41 | 33 | 41 | 0 | #222 |
| `lock` | The lock of a v1a entry: what it is made of, which versions of an agreement begin and end a swap, and that an older copy knows its own | 13 | 13 | 13 | 0 | #225 |
| | | 1304 | 1047 | 1291 | 13 | |

The list `world` asks something else than the others. Its engines wait for half the agreed confirmations, end too early, sign a dropped send again too late or never, lock funds twice, leave `confirm` out of a deadline, do without trials, stop looking for `t` too early, or overpay. Two more go by a node that is on a branch of its own: one takes it for the chain, and one lets it end a leg. One is not on the list: an engine that uses a node whose newest momentum is too old. The other rules cover for it there, and only the tests of that rule notice it. The list needs as many swaps as offline CI runs, and asks for them itself.

The list `rogue` works the same way, with the swaps in which one party cheats. Two fields of an entry are not on it: a wrong creator cannot cheat anyone, and a wrong point type changes the length of the lock, which is compared too. Nor is a v1b Bob who asks for no time to answer. 8,000 random swaps gave him no loss: whatever the block times say, Alice's refund cannot be in one of the next six blocks after `L - 7200`, and his bumps get the claim into one of those. The tests of his limits notice him.

## What the sweeps found

None of the misses was a bug in a published engine. Each was a guard no test depended on.

The most important:
- **v1b's NoM entry check:** no test changed v1b's NoM entry, so `v1b::entry_matches` could have dropped any of its eight fields unseen. Alice's Unlock of that entry reveals `t`.
- **Alice's v1b unlock deadline:** `confirm` could have been dropped from it. Her last Unlock would then confirm after `E`, where the contract refuses it although it still reveals `t`.
- **The Offer's cards:** no unit test reached `names_cards`, by which Bob takes an Offer only for the two cards he holds. The runtime checks a party's own keys against its keystore, so for Alice's identity, account, adaptor point and keys this is Bob's only check.
- **The envelope's signed form:** nothing pinned it. Opening an envelope refuses a changed version, session, agreement or sender before the signature is checked, so the tag or one of these fields could have dropped out of the signed bytes unseen. The engine would still have talked to itself, but no longer to another peer of version 1.
- **The message bodies' forms:** the pinned signed form covered only an Accept, and the test of distinct forms changed whole bodies. So a funded leg's entry or pre-signature, any field of `BtcFunded` or its two lengths, and `NomFunded`'s entry could each have dropped out of the canonical form unseen, and the envelope's signature would no longer have covered it. Nor did a test pin the JSON spelling of an Abort's reason.
- **The Bitcoin node client:** its tests caught 4 of 24 mutants. None tested the verdict on whether a noted block is still in the active chain, which is how a reorganization deeper than the agreement's depth shows. Nor did a test cover how the client reads a package's result, an "already known" refusal or an incomplete wallet signature.
- **The journal's limits:** no test wrote a record or a journal past its size limit, opened a journal over its limit, or wrote after a write whose outcome was unknown. Without its first privacy check, opening a journal that others can read would still have refused it, but only after truncating an interrupted write at its end.
- **The hold after a deeper reorganization:** the rule and the check of the notes each had a test, but no test sent a Create through both. Without the hold, a party would have locked its funds on a chain that had just proved less final than agreed.
- **A dropped send's replacement:** no test let the dropped block come back with another block of the account on top of it. A replacement built on that one would have executed too.
- **A bid above another send:** no test needed the rule that a bid leaves the place of another send alone, since both were due for one in the same momentum. The rule was wrong too. It held back a Reclaim above an Unlock whose entry had expired, and Bob's Unlock above his Reclaim. Now a bid is for the Unlock first, and a send that the session no longer wants is only in the way (`Runtime::bidder`). The code was not published yet.
- **An entry that is gone:** the runtime reads the confirmation of a party's own sends before it reports an entry as gone. No test noticed when it did not: Bob's Reclaim came first in a round, which hid it. Once the Reclaim had moved to the end, 40,000 random schedules of the v1b model found a Bob who waited for an Unlock for good. The engine has the step, and the models had left it out. They have it now, and a test of the runtime needs it (#156).
- **The commands for a lost disk:** the tests of `adopt`, `reclaim`, `repair` and the look for an older copy followed what a party would do, and hardly what it could get wrong. `adopt` could have taken a Create with another sum, for another agreement or from another account, or gone on with the keys of another swap. A Reclaim that the contract had refused could have kept Bob from adopting, and so from answering. One of another entry could have made `reclaim` say that the tokens were back. And `run` could have ended without a word although the node was too far behind to show a lock. Two of the checks did nothing that another one did not do already, and are gone (#221).
- **Node checks:** nothing tested the refusal of NoM chain 1, a Bitcoin node's genesis, or its release.
- **A node's answers:** no test gave the parsers of hex, Bech32 or amount fields a malformed value. Without the bound on its digits, the amount 2^256 + 1 would have read as 1. Nor did a test refuse an answer with another HTTP status or JSON-RPC version, or a genesis momentum at another height.

A sweep asks whether a test notices a change, not whether the rule is right. The first list of the fee bump's climb (#175) was caught as well as any other. Two reviews then proved with probes that the rule itself was wrong near the locktime: it counted the blocks before Alice's refund by their average time. The tests had used a block every ten minutes, and so had not noticed either. They use random blocks now.

Some tests did not reach the check they named:
- The FIFO in the passphrase test had mode 0644, so the permission check refused it before the file-type check.
- Two HTTP framing cases lacked a body. Without the rule they named, each still failed, for the missing body.
- The test that a silent resolver gets one lookup at a time let a second one panic. That was on a thread of its own, where nobody saw it.
- The test of a node that is behind let one momentum come before each round. No bid may count them, but one would not have been enough for a bid either.

Some mutants were caught by nothing but the host. The fake nodes of the runtime's tests used to open a connection for each question, and in a fast build a whole run used up the ports: over a hundred tests failed at once, and the mutant counted as caught. The tests also left their folders behind, until a disk was full. Since #196 and #197 they need no ports and leave no folders, and every list ran again. Of the mutants that had counted as caught, four were not:
- `outbid` OB60 and OB62: whether a search for proof of work ended early depended on how fast the machine was, and a later change had taken away the case that one test was named after. Both tests make their case themselves now, one of them with the clock and the hash rate of the simulated world.
- `session` A29: a later change had made the tests' way to this rule too short to notice it. The rule has a test of its own now.
- `rogue` RP19: random swaps noticed it because Bob never ended. He ends now once the bitcoin has gone for good, so the fault does no harm there any more. A test of the session notices it, and it is on that list, as B26.

The lists before `recovery` ran once more after #222, since the engine had changed a lot. Two mutants of `runtime` that had been caught no longer were: RG123 and RG127, with which a party takes its Unlock for too late although a momentum before the expiry took it, or took the block that it replaced. The engine was right, but their test had stopped asking. Since #208 the session's time stays close to that of the newest momentum, and the one that the test began with was a second too old for the question to come up. The test starts later now. It also has a case in which the Unlock really is too late, and fails if no round says so (#223).

A nonce can be lucky as well. In the first run of `hang`, a test of what an Unlock pays caught HG4, which has nothing to do with that. It took for granted that a search of a tenth of a second finds no work of difficulty 750 million, and about one in a thousand does. That test and two more like it search in the simulated world now, and HG4 has a test of its own. To find others, the whole library ran a hundred times. Two more failed now and then, one of them written just before for the fault OB60. They leave no room for luck now, and another 150 runs were clean.

Two loops in the tests of dropped sends had no limit. Under mutant RG68, which leaves the node's taking of an Unlock out of the journal, one of them never ended. The script stopped waiting after half an hour, but the test ran on. Both loops now have a limit, and so has one in the tests of lookups that BA20 kept going. The script stops a test that hangs.

The whole sweep ran again after #243, which changed how a party judges its node's chain. Ten of 1,300 mutants were not as recorded, and none of them showed a fault of the engine:
- Five were caught by nothing any more, or had never been. Each has a test now that makes its case by itself: `runtime` RG127, where the round now reads the newest momentum once, so that only a failed call leaves a replaced block unseen. RG152, where another rule now makes Bob's message too, but not while his node is cut off. RG157, which matters only for a Create that the node refuses. RG161, a limit of ten seconds. And `seek` SK18, where Bob no longer asked the further nodes before his entry was gone.
- `rogue` RP9 had hung on luck. A v1b Bob whose entry expires too early told Alice of it so late that she hardly ever unlocked at all. He tells her earlier now.
- `world` WD2 let a Create count at half its depth. That does no harm any more, since a party learns that the chain never took its Create. It is a fault of an Unlock or a Reclaim now.
- `recovery` RY55 took away a least depth that the engine now has in one place for all. It is gone, and so is the second one. RY108 and RY121 no longer compiled, and are written anew.

The next run had one more, `outbid` OB124: a party that forgets which block of a send it is at, so that it aims each further one at the same moment before a momentum. Only the swaps with full pools had noticed it, by luck. So the two runs were searched for other mutants that nothing but random or crowded swaps had noticed. There were five, outside the two lists that ask for just that: `outbid` OB123, `receive` RC1 and RC18, `status` ST9, and `time` TM8. All six have a test of their own now.

## What is left

| Mutant | Why no test catches it |
| --- | --- |
| `bitcoin` P2, C2: no check that the funding transaction or the claim template re-encodes to the same bytes | rust-bitcoin 0.32 refuses a trailing byte, a non-minimal count and a witness flag without witnesses before the check runs. A test pins the refusal of a non-minimal count. |
| `runtime` RG11: `keys_match` lets a Bob keystore hold an adaptor | `Keystore::checked` refuses a Bob key file with an adaptor secret, so no such keystore can be read. |
| `entries` E11: v1a's filter on the Unlock's entry id | ptlc-crypto-core refuses a call for another entry (`UnlockError::Entry`). |
| `limits` V4: Ed25519 `verify` for `verify_strict` | It does not compile without a trait import. |
| `files` K10: a sealed key file's role against its document's | The role is in the additional data of the XChaCha20-Poly1305 encryption, so changing it fails decryption. Only a file sealed with the passphrase could reach the check. |
| `files` K19: the mailbox's file-type check | Reading a FIFO or a directory without blocking gives no message either. |
| `nom` A4: the Unlock decoder's refusal of a word of 2^63 or more | On a 64-bit host, an offset or a length that large already reaches past the call data, so the read fails anyway. |
| `tcp` T7: the time budget of one `receive` | One address's connections share `CONNECTION_BUDGET`, so reaching it needs connections from more source addresses than a test host has. |
| `btcnode` Q10: the block hash of a transaction with no confirmations | Such a transaction has already read as unknown, so the hash is never kept. |
| `wire` W3: the refusal of an empty amount | Parsing an empty string fails anyway. |
| `journal` J8: the check that the session directory opened is the one inspected | Only a directory swapped between two system calls reaches it, a race that no test can order. |
| `journal` J14: reading back each frame after it is written | Only a disk that returns other bytes than it was given reaches it. |
