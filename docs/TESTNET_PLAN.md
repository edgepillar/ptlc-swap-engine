# Test network readiness plan

The engine runs on a local go-zenon devnet with Bitcoin Core regtest or signet, and with synthetic keys. This plan lists what a public test network needs: Bitcoin signet or testnet4, and a Zenon test network. For each item it records:
- the current state;
- a selected design, where there is one;
- how a test would show the design holds.

Decisions that are still open are marked **Unresolved**.

Nothing here authorizes running on a public network. That is item 1, and each run waits for the owner's decision. The owner approved three swaps on public signet, which are done.

## 1. Network enablement

**State.**
- `BitcoinNetwork` has two variants, `regtest` and `signet`. The runtime checks the chain name and genesis that `bitcoind` reports, and a party with nothing at stake yet refuses a signet node in its initial block download.
- Each party's card names the network of its Bitcoin address, and an Offer is made and taken only if both match the terms.
- `make demo-v1b` with `DEMO_BITCOIN=signet` settles a swap on a private signet that connects to no other node.
- Three swaps have run with the Bitcoin leg on public signet and the NoM leg on a local devnet: one settled, one settled with a bumped claim, and one was refunded. `docs/SIGNET_RUNBOOK.md` has the results.
- The NoM side refuses chain identifier 1 (mainnet) and any genesis other than the agreement's.

**Design.** Each network is a variant with its address encoding, chain name and clock lead. Mainnet stays refused on both chains. A `testnet4` variant comes later, if at all: its blocks may have minimum difficulty when their timestamps run ahead, so its clock is a poorer base for `L`, and its addresses are spelled like signet's.

**The clock lead.** A miner that sets most of the last eleven Bitcoin block timestamps can push the median time past up to about two hours ahead of the clocks, since nodes accept timestamps up to two hours in the future. Alice's refund would then open early, while Bob's claim window is measured against `E`. So a signet agreement is valid only with `L - E >= 7200 + confirm + btc_window`, and Bob's `answer_at_least` counts the time up to `L - 7200`. An independent review of the session machines found this. Regtest keeps its shorter windows.

**Signet measurement.** `scripts/signet-clock-lead.sh` offers a private signet node six blocks from a second node whose clock runs ahead. Bitcoin Core 32.1 refuses a block 7,201 seconds ahead of its own clock as `time-too-new`, and takes it at 7,200. The six blocks put the median time past 7,200 seconds ahead.

The same was done once, by hand, to a swap on the devnet and a private signet. Bob stopped after his Accept, and `L` was 7,320 seconds after `E`. The six blocks took the median time past beyond `L` 151 seconds after `E`. Alice's refund was confirmed about 7,160 seconds before `L`. So the lead is real, and an agreement without it would let a refund overtake Bob's claim.

**Unresolved.**
- Whether and when the engine may run on a public test network again. Such a run broadcasts transactions that others can see.
- Which Zenon test network, chain identifier and genesis to accept. On 2026-12-27, go-zenon's `testnet` branch ([590f43c](https://github.com/zenon-network/go-zenon/tree/590f43ca7a24dccd8e883bc8903a0cb02e54528a)) did not have the PTLC contract. The branch `dev-0.0.x`, the release candidates of 0.0.11 and the new node `go-zenon-v1` have it. So the runs on public signet had only a devnet of their own for the NoM leg.

## 2. Finality and reorganizations

**State.**
- **NoM.**
  - A party relies on its own sends once they have the agreement's `confirmations` momentums.
  - It relies on the peer's entry once the peer's Create has them.
  - The contract's verdict on a Reclaim is read from the momentum store.
  - An entry that disappears from `getById`, which reads the account pool, counts as gone only once the receive that removed it has `confirmations` momentums. The contract's blocks are confirmed in height order, so the runtime waits for the block that was the contract's frontier when it first saw the entry missing. It notes that block's height and hash. If another block has taken its place, the receive may have moved higher, and the wait starts again from the new frontier (#96).
- **Bitcoin** (#79).
  - Bob waits for `bitcoin.confirmations` blocks on Alice's funding before he funds.
  - A spend of the funding output counts only once it is `bitcoin.confirmations` blocks deep. Until then each party follows the node through a reorganization and keeps its own claim or refund going.
  - The runtime names the spend and its depth from one view of the chain. It finds the spender in the newest `bitcoin.confirmations` blocks, and reads the tip before and after. Bob needs no txid for Alice's refund, which her refund leaf lets her sign in any form.
  - The v1b model replays one-block reorganizations that move a spend higher or drop it, with one to three required confirmations. A live test invalidates the block that holds Bob's claim.

**Remaining.**
- **Deep reorganizations.** A Bitcoin transaction whose block, the one that held it `bitcoin.confirmations` deep, no longer holds it is reported. The runtime then holds every new send that commits funds or reveals `t`; claims, refunds and Reclaims go on. A live test shows Alice keeping `t` after her funding block is taken away.
  - The momentum that confirmed an entry's Create is watched the same way on NoM. What the runtime noted, and a reorganization once seen, survive a restart in `chain-watch-v1.json`.
  - A runtime stops watching when its session ends. It also notes the momentum of each of its own NoM sends and the block of the funding spend once they are deep (#97). `ptlc-swap recheck` later compares everything noted with the chains, without writing anything, and fails if something moved. The live settle test rechecks both parties, and the deep reorganization test sees the recheck name the lost funding block.
  - A review of #92, #96 and #97 found three gaps, closed in #99:
    - A held send could be prepared before any watch looked again at the notes. Bob's funding depth is latched, and Alice's Unlock comes before her entry watch.
    - A node that could not find a noted transaction, for example while its index caught up, raised a permanent alarm.
    - A deep NoM reorganization that dropped a Create was not seen once the entry left the pool.
  - In one CI run of the deep reorganization test, Alice's funding came back neither into a block nor into the mempool after its block was invalidated, so her refund had no output to spend. The likely cause is the test's own command: `invalidateblock` puts back the transactions of the ten newest blocks only ([`InvalidateBlock`](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/src/validation.cpp#L3597)), and by then the funding can lie deeper. A node that changes to a longer branch puts them all back: tried on regtest with a transaction 14 blocks deep. Since #101, Alice broadcasts her prepared funding again whenever her node knows it neither in a block nor in its mempool.
  - A second failure of the same test, on #103, showed why #101 did not fire. With `-txindex`, `getrawtransaction` still finds a transaction in a block that a reorganization left behind. It reports that transaction with a block hash and no confirmations, which the client read as "in the mempool". A transaction found in the mempool carries no block hash. Since #105 the client counts such a transaction as unknown, as its documentation already said. A local node showed exactly that form for a transaction whose block was invalidated and whose input a later block spent.
  - Every note is now checked just before a held send. The check asks whether another block is at a noted Bitcoin block's height in the active chain, and whether another momentum is at a noted momentum's height. A node that cannot tell makes the send wait, including a Bitcoin node still reconnecting its blocks after an unclean restart. The Create's momentum is checked whether or not the entry is in the pool.

**Tests.**
- Done (#96): a NoM model (`runtime::removal`) of contract blocks, momentums that confirm them in height order, reorganizations shallower than `confirmations`, and watch rounds, in which a removed entry can come back. The watch reports an entry gone only once the receive that removed it is deep, and always does once it is. Waiting on the frontier height alone fails the model: a receive dropped and replaced a block higher was taken as deep one momentum early. The model now also drops the contract's receive of the Create. That takes the entry away without a removal, and so does a node that is still syncing: the entry is not gone then.
- Done: a regtest scenario that invalidates a block two or more deep (`alice_holds_her_unlock_after_a_deep_reorganization`).
- Done: a NoM reorganization on the devnet. A live test splits its nodes in two and joins them again, so that the side of Alice's node rolls back the momentum with her Unlock (`an_unlock_that_a_reorganization_drops_past_her_deadline_goes_out_again`). Another test takes both Creates away once they have the agreed `confirmations`. Alice's runtime was not running then. Started again, it keeps her Unlock back, and `recheck` names both lost momentums (`alice_keeps_t_after_a_deep_reorganization`).

## 3. Fees

**State.**
- Bob bounds the agreement's fee (`fee_sat_at_least`, `fee_sat_at_most`).
- Each party bumps its own claim or refund while it is unconfirmed, with a child that spends the party's own output (#75, #82). The package feerate doubles at each step, up to a cap (`runtime::bump`). A step comes once a block has passed the spend over, and Bob's steps grow when the headers say that few blocks are left before Alice can refund.
- A claim or refund the node refuses on its own, because its mempool is full, goes out with its child as a package (#107). A restart goes on from the child in the mempool.
- One below the node's relay floor goes out in a package only from Bitcoin Core 31.0 on ([bitcoin/bitcoin#33892](https://github.com/bitcoin/bitcoin/pull/33892)). A party asks its node before it commits, and locks no funds if its claim or refund could not go out (`runtime::relay`). A live test runs a claim that pays 10 sat, on 32.1 and on 28.0.
- The first step starts from the node's `estimatesmartfee` when that is higher than the configured feerate (#84).
- Live tests deprioritize a claim and a refund with `prioritisetransaction`, and the parties' children get each mined.
- On NoM, a block pays with plasma, and full momentums raise its price. An Unlock pays with nearly all the fused plasma of its account, and any send that three momentums pass over is replaced by one that pays more (`runtime::outbid`). Two live tests fill the devnet's momentums. A party can ask for a least price of its Unlock with `--min-unlock-price`; none is asked for by default. A peer with enough fused QSR can still hold an Unlock back, and no amount of the party's own rules that out. `docs/SAFETY.md` says what it takes (Known limitations).

**Remaining.**
- Bitcoin Core 28.0 to 30.x lets a package lift a version 3 (TRUC) transaction over the relay floor. Making the claim and the refund version 3 would change what both parties agree on. With an agreed fee above every node's floor, nothing needs it.
- On a public network, check how quickly the estimate reacts to a fee spike within the time Bob has before Alice's refund can become valid.
- An Unlock that a peer cannot hold back by driving up the price of plasma. That needs a rule of go-zenon's: the engine can only pay.

**Regtest measurement.** `scripts/fee-spike-regtest.sh` builds a small fee market on a private regtest node. It makes blocks small with `-blockmaxweight`, runs a calm phase of low-fee transactions that all confirm, then adds 50 sat/vB transactions that leave the low-fee ones waiting.
- With Bitcoin Core 32.1, `estimatesmartfee` for targets 2 and 6 stayed at the 0.1 sat/vB relay floor, reported as `mempool_policy`, through 20 spike blocks. This held when the high-fee demand fit in each block.
- When the high-fee demand exceeded a block, the estimate gave no answer after 7 spike blocks for target 2, and after 13 for target 6.
- It never showed the spike.

**Decision.**
- The engine does not rely on the estimate to follow a spike. The estimate can only raise a step, and the doubling from `--bump-feerate` is what reaches a spike's level. `COMMAND_REFERENCE.md` gives the time this takes, so that it can be fitted before Alice's refund can become valid.
- Whether a node on a public network, with its longer history, reacts faster is still not known. The runs on public signet could not show it: blocks were about 6 % full, and the estimate stood at the floor. This measurement covers one Bitcoin Core version, on an artificial market.

## 4. Funding message size

**State** (#78). A funding transaction may have up to 30,000 bytes, about two hundred inputs. The peer envelope and the journal record are 64 KiB each, and `BtcFunded` carries the transaction in hexadecimal. Alice's runtime refuses a larger transaction before it journals or broadcasts it.

**Design, if larger transactions are needed.**
- `BtcFunded` would carry the funding txid and output index instead of the transaction.
- Bob's runtime would read the output's amount and script from his own node, which already runs with `-txindex`. The session would check them against the agreement before relying on the output.
- This changes the v1b message format.

**Decision.** Not implemented. Two hundred inputs cover a funding transaction built from an ordinary wallet. A larger one is refused before anything is journaled or broadcast, so the limit cannot strand funds. The design above would change the v1b wire and journal formats, and with them every recorded session and the kill harness's fixtures. It would also make Bob depend on his node's index for the funding output. It is the plan if a real need for larger funding transactions appears.

## 5. Keys

**State.** Keystores are files with mode 0600. With `--passphrase-file`, the keystore is sealed at rest.
- **Key derivation.** Argon2id at the second recommended costs of RFC 9106 derives the key.
- **Encryption.** XChaCha20-Poly1305 encrypts the keystore under a random nonce.
- **Crates.** They come from RustCrypto: `argon2` 0.6.0 and `chacha20poly1305` 0.11.0, both under MIT or Apache-2.0. Their nineteen added dependencies are under the same terms, and no existing version changed.

**Process memory** (#100). A running process must hold its keys. Every `ptlc-swap` command therefore first:
- sets its core-dump limit to zero, so a crash writes no keys to disk, for example through a system crash collector;
- on Linux, clears its dumpable flag, so other processes of the same user can neither trace it nor read its memory through `/proc`.

Lowering the limit and clearing the flag are always permitted, so a failure stops the command. The library still forbids unsafe code. The binary allows it in one function, for these two system calls.

**Remaining.**
- Hardware or wallet custody. This needs a device and its signing protocol, and a v1b claim needs an adaptor signature that ordinary hardware wallets do not produce.
- Keys stay in the process's memory while it runs. Locking them against swap would have to cover every copy the signing code makes. Locking the whole process would need a locked-memory limit large enough for Argon2id's 64 MiB, which ordinary limits are not. This is left to the operating system's encrypted swap.

## 6. Remote nodes

**State.** Done (#94) behind the `tls` Cargo feature, which is off by default. Without it, the client speaks only plain HTTP/1.1 to nodes on trusted local networks.

**Design.**
- `run` takes an `https://` node URL together with `--rpc-pin` or `--bitcoin-rpc-pin`: the SHA-256 digest of the DER encoding of the one certificate the node may present. An `https://` URL without a pin, or a pin with an `http://` URL, is refused.
- The client speaks TLS 1.3 only, through `rustls` 0.23.46 with `ring` 0.17.14 as its only provider. A custom verifier accepts exactly the pinned certificate and checks the handshake signature with that certificate's key.
- No certificate authority, host name or validity period is consulted, as with a known SSH host key.
- A body framed by the end of the connection counts only after the server's close_notify alert.

**Test.** Unit tests run a local TLS 1.3 server with a throwaway certificate:
- the pinned certificate is used;
- another certificate is refused before the request is sent;
- the pinned certificate without its key fails the handshake signature check;
- a connection-framed body cut short without close_notify is refused;
- a server that never answers the handshake is cut off at the request's deadline;
- a plain HTTP server cannot answer an `https://` endpoint.

Removing the digest check, or the signature check, makes a test fail. CI lints and tests the build with and without the feature.

The live suite also reaches the devnet and regtest nodes through a local TLS 1.3 front with a throwaway certificate (`tests/devnet_tls.rs`). Over the pinned connection, the NoM genesis and frontier, a whole Bitcoin block and a wallet call match what plain HTTP returns. Any other pin is refused.

**Unresolved.** An independent review of `rustls` and `ring` in this use, and pin rotation: a new node certificate needs a new pin and a restart.

## 7. Peer transport

**State.** One party has to be reachable, and the other calls it. The one that listens accepts anyone who reaches its port, and answers only the peer. Each message is signed and bound to the session. A flood of connections can delay peer messages, but not chain actions.

**Loss.** A connection that the read budget cuts short loses its message, while the sender believes it was delivered. Every journaled message now goes out again each minute until the session ends (#80), so the message arrives later. Since then, the sender also learns whether its messages have been read ("One address" below).

**Budget per address** (#85). The connections from one address share one read budget per round; further ones are read only briefly. Idle connections from one address therefore cannot keep a delivery waiting for more than a round. Nor can connections full of messages that are not from the peer (#192).

**One address.** Until then, each party had to be reachable for the other, which two computers at home are not. A tunnel back through `ssh -R` was no way out: if the network goes away without a word, the far end holds the port, and no new tunnel can take it. In a trial, that lasted until the old connection was ended by hand. Such a tunnel also takes a connection for a party that is not there, and the message was gone until the next minute. Now a party that has the other's address connects to it, gives its messages and gets the other's in the answer, so one address is enough. Each keeps a message until the other has said that it has it. In a trial through `ssh -L`, the tunnel hung for 50 seconds right after Bob had locked, and Alice's process was killed meanwhile. Both got what they had swapped for.

**Allow list.** With `--accept-from`, connections from addresses outside the list are closed unread, at the cost of a fixed peer address. Without it, a flood from many addresses can still delay peer messages.

**Review** (#103). An independent review of the transport found that the sending side could stall a round:
- Each send and receive tried to deliver the outbox, with a DNS lookup that had no time limit, two seconds of connect and two of write.
- The runtime resends every journaled message at the start of a round, so a silent peer cost several seconds before any chain action.

Now:
- A delivery takes at most two seconds in all, with the lookup on its own thread.
- After a failure, the next delivery waits 15 seconds.
- Failures and refused connections reach the runtime's notes.

The review's smaller points are fixed too:
- An address over its budget no longer adds ten milliseconds per idle connection, so 120 idle connections cost a round no more than one budget.
- IPv6 addresses share a budget by their /64.
- One round takes at most 64 envelopes, and ignored ones are counted in one note.
- Every resolved address is tried.
- An accept error keeps the envelopes already read.

## 8. The way to a pillar

**State.** A go-zenon node hands a block that comes in over its RPC to its peers, and those do not pass it on. So one of them has to be a pillar, and nothing in the RPC says which are. Alice sends a block that moves nothing before she locks bitcoin and before she shows `t`, and goes on once a momentum has it (`runtime::trial`). With `--also-rpc`, a party gives each block to more nodes than its own (`runtime::spread`). `docs/SAFETY.md` says what that does not cover (Known limitations).

**Remaining.**
- Measure on a public Zenon test network how many momentums a block from an ordinary node waits for, to choose `confirm`.

## Order

Items 2 to 8 are done, apart from the remaining parts each item lists. Item 1 has had its first runs on signet. Any further run on a public network is a decision for the owner.
