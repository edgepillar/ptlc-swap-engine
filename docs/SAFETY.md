# Safety model

This document states what the swap engine guarantees, what those guarantees assume, where the code enforces them, and what it does not handle. It is a reading aid for review and does not replace one. Application and core use remain **NO-GO**. The engine runs on local development networks only.

`docs/MVP_PLAN.md` holds the plan and its decisions. `docs/DEVNET_SWAP.md` explains each command and gives the timing rules of both profiles.

## Threat model

The counterparty is an adversary. It may run any software, publish any transaction the chains accept, delay or withhold any message, and choose the terms of its Offer. The engine protects the party that runs it. It does not need the peer to follow the protocol, to run this engine, or to publish its sends in any particular way.

The engine trusts its own two nodes: the go-zenon node and `bitcoind`. It also trusts the host it runs on.

## Guarantees

Assume a party runs the engine unmodified and the assumptions below hold, whatever its counterparty does. Then:

1. **Atomicity.** The party pays only if it is paid:
   - In v1a, Bob's short leg is unlocked only if he can unlock Alice's long leg in time. Alice's long leg is unlocked only after she has unlocked the short leg.
   - In v1b, Bob's NoM entry is unlocked only if he can claim the bitcoin before Alice can refund it. Alice's output is claimed only after she has unlocked the entry.
   - Otherwise each funder gets its own funds back.
2. **Bob's limits.** Bob funds only an agreement within the limits he wrote before the Offer arrived (`accept --expect`). The limits cover:
   - what he pays and receives, net of the Bitcoin fee;
   - how long his funds may stay locked;
   - the least time he has to answer Alice's Unlock, measured from the expiry that the contract enforces, not from the deadline an honest Alice keeps;
   - the confirmation depths.
3. **Crash safety.** A process killed at any point and restarted ends in the same outcome as an uninterrupted run:
   - The runtime journals every decision before acting on it.
   - It journals every block or transaction it signs before the block or transaction leaves the process. Two kinds are not journaled, and a restart builds new ones from what is:
     - a bump's child, built from the journaled claim or refund; the climb resumes from the journaled preparation;
     - the receive blocks that collect a payout. A send is received only once, so a second one changes nothing.
   - It never signs a different block for an intent it already published.
   - On opening, it syncs the journal before acting on it, so a power loss after a kill cannot lose a decision that a restart has already acted on. A last frame that a power loss left with zeroed pages was never synced, and it is dropped as an interrupted write (#108).
   - A peer message that cannot be delivered is noted and sent again each minute; it never stops a round or a restart.
4. **Authenticated messages.** Every peer message is signed and bound to the session, the agreement digest and the sender. A message that fails verification changes nothing.

## Assumptions

| Assumption | Why it matters | What the code does |
| --- | --- | --- |
| The local clock stays within `skew` of the chain's momentum time. | The session takes deadlines from the local clock. The contract judges each send by its confirming momentum. | `runtime::chain_permits` checks three sends against the frontier momentum: a Create goes out only before the funder's deadline, a Reclaim only once the expiry has passed, and Alice's Unlock only before her deadline. |
| A NoM send is confirmed within `confirm` seconds. A Bitcoin transaction is confirmed within `btc_confirm` seconds. | The honest party's own margins are built from these. | None. A slower chain can make a late send of one's own fail. |
| Bob is online from Alice's last possible Unlock (`E_short` or `E`) until his own answer is confirmed: until `E_long` in v1a, or `L` in v1b. | Bob must learn `t` and use it in time. | Bob reads Unlock and ProxyUnlock sends from any account in the PTLC contract's receives, and Alice's own unconfirmed sends. He learns `t` in the first round after it is published. The contract's receives are read again until they are `confirmations` deep, so a reorganization that moves a ProxyUnlock's receive to a height already read is still seen (#111). In v1b he watches from his Create on (#106): Alice needs nothing from him to unlock, so she can do it as soon as she sees the Create on chain. `answer_at_least` lets him demand enough time. |
| Bitcoin's median time past does not run ahead of the clocks. | The refund opens once the median time past exceeds `L`. Bob's claim window is measured against `E`. | Nothing on regtest. A miner that sets most of the last eleven block timestamps can push the median up to about two hours ahead, because nodes accept timestamps up to two hours in the future. On regtest any party can mine. A public network needs `L - E` of at least 7,200 seconds plus `confirm` and `btc_window` (plan item 1). |
| Each party's NoM node and `bitcoind` report the chain truthfully. | Entries, confirmations and spends come from one node per chain, which is not cross-checked. | The engine refuses chain identifier 1, a different genesis, a non-regtest Bitcoin chain and a `bitcoind` without a synced transaction index. It checks every entry against the agreement. It also bounds the time a request may take. |
| The agreement's `confirmations` momentums and `bitcoin.confirmations` blocks are final. | A deeper reorganization is not handled. | The peer's entry counts only once its Create has `confirmations` momentums, and an entry counts as gone only once the receive that removed it has them. Bob funds only after Alice's funding has `bitcoin.confirmations` blocks. A spend of the funding output counts only once it is `bitcoin.confirmations` blocks deep. Until then each party follows the node through a reorganization and keeps its own claim or refund going. |
| A party without fused plasma can finish a proof-of-work search inside its window. | A search takes seconds to minutes, depending on the machine. | The runtime records how long the search took, so the session refuses a block that is ready only after its deadline. |
| The Bitcoin fee in the agreement is enough to confirm in time, or the parties' bumps are. | The claim and the refund have a fixed fee. Each can be bumped through its own output. | Bob bounds the fee with `fee_sat_at_least` and `fee_sat_at_most`. With `--bump-feerate`, a party spends its own claim or refund with a child while it is unconfirmed. One the node refuses on its own, for instance below the relay floor, goes out with its child as a package (#107). The first step uses the node's estimate when that is higher. The package feerate doubles at each step, up to a cap (`runtime::bump`). Only regtest is accepted. |

## Enforced properties and their tests

| Property | Code | Tests |
| --- | --- | --- |
| An Unlock is found whoever publishes it, including as a ProxyUnlock from another account, in any encoding the contract reads | `Runtime::scan_unlocks`, `abi::decode_unlock` | `bob_learns_t_from_a_proxy_unlock_by_another_account` and `bob_claims_after_a_proxy_unlock_by_another_account` (live); unit tests; parity with go-zenon's ABI on 4,600 calls |
| Bob's limits hold against an adversarial Offer | `session::expectation` | Every limit at its boundary; `a_fee_that_burns_bob_s_output_is_refused`; `inflated_margins_cannot_shrink_bob_s_window` |
| The contract receives sends in confirmation order and judges them by the confirming momentum | Relied on by the deadlines; go-zenon enforces it | Every live v1a scenario (`contract_rules_hold`) |
| Atomicity under random confirmation and message delays, pauses and crashes | `session::v1a` | `random_schedules_keep_the_swap_atomic` |
| v1b atomicity under random block intervals and transaction delays, one to three required confirmations, one-block reorganizations that move a spend higher or drop it, message delays, pauses and crashes | `session::v1b` | `random_v1b_schedules_keep_the_swap_atomic` (model) |
| Every crash point recovers | `session::journal`, runtime | `every_crash_point_still_*` (model); `tests/devnet_crash.rs` (live, both profiles) |
| A journal is truncated only after an interrupted write; any other damage is refused | `session::journal::replay` | `every_cut_and_bit_flip_replays_only_to_a_recorded_state` |
| An Unlock that the node dropped does not hold back the funder's Reclaim. Only an Unlock confirmed before the expiry does | `unlock_in_time` in `session::v1a` and `session::v1b`, with `runtime::chain_permits` | `bob_reclaims_after_the_node_drops_alices_unlock` (model); `bob_reclaims_unless_an_unlock_was_confirmed_in_time`; `bob_reclaims_the_nom_leg_unless_alice_s_unlock_was_confirmed_in_time` |
| A leg is reported as reclaimed only if the contract executed the Reclaim, so a Reclaim that lost a race to the peer's Unlock is reported as redeemed | `runtime::reclaim_verdict`, `Funded::end` | `the_contract_s_receive_decides_the_reclaim`, `funders_reclaim_only_from_expiry_plus_skew`; the live refund scenarios and the kill harness |
| A peer's entry counts only once its Create is deep enough | `runtime::deep_enough` | `an_entry_counts_once_its_create_is_deep_enough` |
| No connection or node response can stall a round | `runtime::tcp` (`Bounded`), `http` (`Deadline`) | `a_trickling_connection_cannot_stall_a_round`, `idle_connections_cannot_stall_a_round`, `a_trickling_server_cannot_hold_a_request`, `an_unreachable_peer_costs_one_attempt`, `many_idle_connections_cannot_hide_a_delivery` |
| A NoM or Bitcoin node error fails one action, not the round | `runtime::attempt` | `a_node_error_fails_one_action_not_the_round` |
| A party's child lifts its claim or refund when the node will not mine it at its own fee | `runtime::bump`, `Runtime::bump_spend` | Unit tests of the steps, the fee and the child; `bob_bumps_a_stuck_claim_with_a_child` and `alice_bumps_a_stuck_refund_with_a_child` (live) |
| A payout is found behind other sends | `Runtime::own_payouts` finds the session's own payouts by hash from its sends, however many other sends wait. `runtime::first_payout` scans for others while the session runs; the node lists at most 10,000 pending sends, in hash order, so one listed later is not found | `a_payout_is_found_behind_pages_of_other_sends` |
| Payouts cannot hold back a send | Anyone can make the contract pay an account, by creating and unlocking an entry for it. `Runtime::receive_payouts` signs no receive while the session asks for a NoM send it has not prepared. A receive the node already holds does not hold up a send either (`ready_to_prepare_except`); only one the node does not know does, for at most `REPLACE_AFTER` rounds. Before the session is done, a payout that is not the session's own is received only if it needs no proof of work, and Alice receives none before her Unlock is confirmed: her Unlock reveals her secret, and a send follows a receive the node holds, so a receive someone else timed must not be what it is built on (#109). | `a_stream_of_payouts_does_not_hold_back_a_send` |
| A party's proceeds are received before `run` ends | `Runtime::own_payouts` follows every NoM send of the session, also one whose confirmation the journal missed. Once the session is done, a payout that is no send of ours is received only if it pays a leg's token and amount to this party, as someone else's ProxyUnlock of our entry does. Such a payout hidden behind more than the node's 10,000 listed pending sends stays unreceived; it is still in the account, for any wallet to receive. | `a_payout_pays_a_leg_only_in_its_token_and_amount` |
| A redeemed leg does not read as reclaimed | `Runtime::confirm_before_gone` reads the confirmation of our own Unlock or Reclaim before the entry counts as gone, so a node error on that watch fails the entry's watch too. | `bob_s_unlock_is_confirmed_before_the_long_entry_goes` |
| A Bitcoin spend counts only once it is `bitcoin.confirmations` blocks deep, and a shallower one that a reorganization removes puts the party back to work. The runtime names the spend and its depth from one view of the chain | `Runtime::funding_spend`, `spender_in_block`, the Funding watch and `Output` in `session::v1b` | `only_a_spend_in_a_block_counts`, `the_spender_is_found_by_its_input`, `bob_publishes_a_dropped_claim_again`, `bob_takes_alice_s_refund_as_final_only_when_it_is_deep`, `a_stale_own_depth_does_not_turn_bob_s_claim_into_alice_s_refund`; `bob_follows_a_reorganization_that_removes_his_claim` (live) |
| Proof of work matches go-zenon | `nom::pow` | Unit vectors mined by go-zenon; `a_party_without_fused_plasma_pays_with_work` (live) |

The nightly `Devnet acceptance` workflow runs the demos, the live tests and the kill harness on an upstream go-zenon devnet and Bitcoin Core regtest.

## Known limitations

- **Keys.** They live in 0600 files, sealed with a passphrase when `keygen` is given one (Argon2id, then XChaCha20-Poly1305).
  - The key derivation's working memory, the key document and the passphrase are wiped after use.
  - The passphrase file, the account seed file and the keystore are each opened without following a symbolic link and without blocking on a FIFO. The checks apply to the file opened: a regular file only its owner can read, and for the keystore one with no second name. Each is read into a fixed buffer that is wiped. A key document with a backslash is refused before parsing, since unescaping would copy a secret into buffers that are not wiped.
  - Sealing protects the keystore, not the seed file `keygen` read; delete that file or keep it offline.
  - The document's secrets are encoded and parsed without copies on the heap, and the buffers that hold the document are wiped.
  - There is no hardware or wallet custody, and a running process holds the keys in memory. Every command sets its core-dump limit to zero, and on Linux clears its dumpable flag, so neither a crash nor another process of the same user exposes that memory.
- **Alice's Unlock after her deadline.** Alice publishes her Unlock only before her deadline, so that she never reveals `t` too late. A reorganization shallower than `confirmations` can drop an Unlock that Bob has already read. If that happens after her deadline, she does not publish it again, although `E` may still be `confirm + skew` away. Doing so safely would need the session to know that the Unlock had been in a momentum, not only that it was prepared.
- **Replaced blocks.** After three refusals, the runtime signs a replacement on the current frontier. Each further replacement waits twice as many refusals, so a send the node keeps refusing cannot fill the journal. A send prepared after the one being replaced, and built on it, does not hold the replacement up. A block the node still holds is never replaced, whether a momentum has confirmed it or it waits in the pool: `ledger.getAccountBlockByHash` reads only confirmed blocks, so the runtime reads the account's last 16 blocks by height too (`Runtime::holds`, #111). The engine's own flow never stacks that many, but a second wallet using the same account could hide a pooled original, so the account must belong to the engine alone. A replacement that would come out as the refused block itself, on the same frontier and momentum, waits for the next momentum: the session refuses it as a conflict, and `run` used to stop on it. Before #111, a node that refused to take a pooled block again, as go-zenon does while its acknowledgement rule cannot be read, got a replacement built on top of the original, and both would have executed. If another node confirms the refused original instead, the session does not follow it, and that entry has to be reclaimed by hand. With a single local node this cannot happen.
- **Funding size.** Alice's funding transaction must fit in 30,000 bytes, about two hundred inputs. Bob receives it in one peer message, and each party journals that message; both are limited to 64 KiB. Alice's runtime refuses a larger transaction before it journals or broadcasts it.
- **Transport.**
  - The TCP transport accepts anyone who reaches its port.
    - Each address gets one read budget per round, and an IPv6 address shares its budget with its /64 network. Once that budget is spent, further connections from the address give only what they have already sent, without waiting. So idle connections from one address cannot keep a delivery waiting for more than a round.
    - One round takes at most 64 envelopes. A flood from many addresses can delay peer messages, but not chain actions.
    - With `--accept-from`, connections from addresses outside that list are closed unread. Their number is noted. The list refuses `0.0.0.0`, `::` and multicast addresses, which no connection comes from. A flood that fills the listen backlog first needs a firewall.
  - Sending is bounded too. One delivery, from looking up the peer to its last byte, takes at most two seconds, and every address the peer's name gives is tried. After a failed delivery, the next waits 15 seconds and the failure is noted, so an unreachable or silent peer costs a round at most one attempt.
  - Under such a flood, a connection cut short by the read budget loses its message. Every journaled message goes out again each minute until the session ends, so the message arrives later.
  - The directory mailbox assumes both parties share a host they trust.
- **Reorganizations.**
  - **Within the agreement's depth.** Bitcoin spends of the funding output follow a reorganization shallower than `bitcoin.confirmations`. A NoM entry counts as gone only once its removal is `confirmations` momentums deep, and only if `getById` still misses it after the contract's frontier is read.
  - **What is noted.** Once deep, the runtime notes the block of each watched Bitcoin transaction, and a block at or above the funding spend. On NoM it notes the momentum, with its height, that confirmed the peer's Create and each of its own sends. The notes, and a reorganization once seen, are kept beside the journal in `chain-watch-v1.json`, so a restart neither forgets them nor releases held sends.
  - **Deeper reorganizations.** One happened when the active Bitcoin chain reaches a noted block's height with another block there, or another momentum takes a noted momentum's height. A reorganization that only replaces newer blocks keeps them. The runtime then reports it and holds every new send that commits funds or reveals `t`: a Create, Alice's funding and Alice's Unlock. Claims, refunds and Reclaims go on.
  - **Checks before a held send.** Every note is checked again just before such a send is prepared, since the watches may not have run since: a latched depth, a restart or a long wait. A node that cannot tell makes the send wait; it is never taken for a reorganization. That covers a node that is behind or does not know a block, and a Bitcoin node still reconnecting its blocks after an unclean restart, which reports blocks above its tip as outside the active chain.
  - **A lost funding.** If Alice's node knows her funding neither in a block of the active chain nor in its mempool, she broadcasts it again, since her refund needs its output. This can happen after a node restart without its mempool, or a reorganization whose blocks the mempool did not take back. The transaction was prepared and journaled before, so this commits nothing new.
  - **Unreadable notes.** A watch file that cannot be read, a symbolic link among them, is moved aside for a look. A watch that holds those sends is written in its place at once, so a restart keeps holding them.
  - **After the session.** A runtime stops watching when its session ends. `ptlc-swap recheck`, run once the runtime has stopped, checks the nodes as `run` does. It then compares every note with the chains, and fails if something moved or cannot be checked.
- **Nodes.** The engine trusts its NoM and Bitcoin nodes to report their chains honestly.
  - An `http://` endpoint is plain TCP and belongs on a trusted local network.
  - A build with the `tls` feature also takes an `https://` endpoint with `--rpc-pin` or `--bitcoin-rpc-pin`. It speaks TLS 1.3 to a node that must present the one certificate whose DER encoding has that SHA-256 digest, and prove in the handshake that it holds the certificate's key. No certificate authority, host name or validity period is checked. A new node certificate needs a new pin, so a certificate that renews itself during a session stops the session's node calls until `run` restarts with the new pin.
  - TLS protects the path to a node. It does not make a dishonest node honest.
- **Scope.** There is no PSBT funding, and no network other than the go-zenon devnet and regtest.
