# Safety model

This document states what the swap engine guarantees, what those guarantees assume, where the code enforces them, and what it does not handle. It is a reading aid for review and does not replace one. Application and core use remain **NO-GO**. The engine runs on local development networks only.

`docs/MVP_PLAN.md` holds the plan and its decisions. `docs/DEVNET_SWAP.md` explains each command and gives the timing rules of both profiles.

## Guarantees

Assume both parties run the engine unmodified and the assumptions below hold. Then:

1. **Atomicity.** A party pays only if it is paid:
   - In v1a, the short leg is unlocked exactly when the long leg is.
   - In v1b, Alice's NoM Unlock succeeds exactly when Bob's Bitcoin claim is confirmed.
   - Otherwise each funder gets its own funds back.
2. **Crash safety.** A process killed at any point and restarted ends in the same outcome as an uninterrupted run:
   - The runtime journals every decision before acting on it.
   - It journals every block or transaction it signs before the block or transaction leaves the process.
   - It never signs a different block for an intent it already published.
3. **Authenticated messages.** Every peer message is signed and bound to the session, the agreement digest and the sender. A message that fails verification changes nothing.

## Assumptions

| Assumption | Why it matters | What the code does |
| --- | --- | --- |
| The local clock stays within `skew` of the chain's momentum time. | The session takes deadlines from the local clock. The contract judges each send by its confirming momentum. | A NoM Reclaim waits until the frontier momentum reaches the expiry. Alice's Unlock goes out only while the frontier is before her deadline (`runtime::chain_permits`). Other deadlines still use the local clock. |
| A NoM send is confirmed within `confirm` seconds. A Bitcoin transaction is confirmed within `btc_confirm` seconds. | The margins between deadlines are built from these. | None. A slower chain can make a late Unlock fail after it has revealed `t`. |
| Bob is online between Alice's Unlock and the long expiry (v1a), or until his claim is confirmed before `L` (v1b). | Bob must learn `t` and use it in time. | Bob reads unconfirmed Unlock sends, so he learns `t` in the first round after Alice publishes it. |
| Each party's NoM node and `bitcoind` report the chain truthfully. | Entries, confirmations and spends come from one node per chain, which is not cross-checked. | The engine refuses chain identifier 1, a different genesis and a non-regtest Bitcoin chain. It checks every entry against the agreement. |
| One NoM confirmation and `bitcoin.confirmations` Bitcoin confirmations are final. | No reorganization is handled. | None. |
| A party without fused plasma can finish a proof-of-work search inside its window. | A search takes seconds to minutes, depending on the machine. | The runtime records how long the search took. The session then refuses a block that is ready only after its deadline. |
| Bitcoin fees in the agreement are enough to confirm in time. | Claims and refunds have a fixed fee and are never bumped. | None. Only regtest is accepted. |

## Enforced properties and their tests

| Property | Code | Tests |
| --- | --- | --- |
| The contract receives sends in confirmation order and judges them by the confirming momentum | Relied on by the deadlines; go-zenon enforces it | Every live v1a scenario (`tests/devnet_swap.rs`, `contract_rules_hold`) |
| Atomicity under random confirmation and message delays, pauses and crashes | `session::v1a` | `random_schedules_keep_the_swap_atomic` |
| Every crash point recovers | `session::journal`, runtime | `every_crash_point_still_*` (model); `tests/devnet_crash.rs` (live, both profiles) |
| A journal is truncated only after an interrupted write; any other damage is refused | `session::journal::replay` | `every_cut_and_bit_flip_replays_only_to_a_recorded_state` |
| A peer that reaches the TCP port cannot stall a round | `runtime::tcp` (`Bounded`, per-call budgets) | `a_trickling_connection_cannot_stall_a_round`, `idle_connections_cannot_stall_a_round` |
| A NoM or Bitcoin node error fails one action, not the round | `runtime::attempt` | `a_node_error_fails_one_action_not_the_round` |
| A Bitcoin spend counts only once a block holds it | `BitcoinClient::output_spent` and the Funding watch | `only_a_spend_in_a_block_counts`, `bob_publishes_a_dropped_claim_again` |
| Proof of work matches go-zenon | `nom::pow` | Unit vectors mined by go-zenon; `a_party_without_fused_plasma_pays_with_work` (live) |

The nightly `Devnet acceptance` workflow runs the demos, the live tests and the kill harness on an upstream go-zenon devnet and Bitcoin Core regtest.

## Known limitations

- **Keys.** They live in plain 0600 files. There is no hardware or wallet custody.
- **A dropped Unlock.** It can block a funder's Reclaim. Suppose the peer's Unlock send was seen unconfirmed and then dropped by the node without being sent again. The session keeps treating it as pending and does not reclaim that leg. Funds are not lost to the peer, but the leg stays locked until the operator acts.
- **Reclaim and Unlock race.** A summary can name a lost race as a reclaim. A funder's Reclaim may be confirmed after the expiry while the peer's earlier Unlock is still being received. The contract executes the Unlock and refuses the Reclaim, but the funder's summary may report the leg as reclaimed. This misreports only the outcome; the funds move as the contract decides.
- **Transport.**
  - The TCP transport accepts anyone who reaches its port. A flood of connections can delay peer messages, but not chain actions.
  - The directory mailbox assumes both parties share a host they trust.
- **Scope.** There is no reorganization handling, fee bumping, PSBT funding, remote node over TLS, or network other than the go-zenon devnet and regtest.
