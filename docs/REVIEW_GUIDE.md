# A guide for a reviewer

The repository has about 78,000 lines, and more than half of them are tests. What decides over funds is far less. This page says where that is, in the order in which to read it, and what to ask of it.

No independent security reviewer has looked at the engine yet. In [issue 1](https://github.com/edgepillar/ptlc-swap-engine/issues/1), one reader checked an earlier prototype, at `1117067`. Almost all of its code has been replaced since. If you review a part, please say there which one, and at which commit.

Read `docs/PROTOCOL.md` first: what the parties send and publish in both profiles, and by when. `docs/MVP_PLAN.md` has the reasons for the timing. Then read the assumptions in `docs/SAFETY.md`.

## What decides over funds

| | Files | What to ask |
| --- | --- | --- |
| 1 | `src/session/agreement.rs`, `src/session/expectation.rs` | Does `validate_new` refuse every set of terms in which one party can wait out the other? Do Bob's limits (`check`) cover every number that Alice writes? |
| 2 | `src/session/v1a.rs`, `src/session/v1b.rs` | These are pure state machines: `apply` takes an event, and `actions` says what is due. Is there an order of events in which a party funds, or shows `t`, before what it relies on is as deep as agreed? One after which it stops watching too early? |
| | `src/session/lock.rs`, about 70 lines | How the lock of a v1a entry is made from the funder's key and the agreement. Does an entry fit one agreement only, whatever the peer writes? This is newer than the rest, and only its author has looked at it so far. |
| 3 | `src/bitcoin.rs`, `src/bitcoin/`, and the functions at the top of `src/session/v1b.rs` | The funding output, its claim and its refund. Can the peer take the output in another way than agreed? Does Alice sign anything but the one claim (`pre_sign_claim`)? |
| 4 | `src/runtime.rs`: `round`, `execute`, `publish`, `publish_bitcoin`, `chain_objects`, `keeps_t_back`, and `src/runtime/time.rs`, which says what time it is for the session | The step from a decision to a send. Is each send journaled before it goes out? What does a wrong or lost answer of a node lead to? |
| | `src/runtime/nodes.rs`: `Head` and its `settles`, and in `src/runtime.rs` `is_final`, `newest_sure`, `judge_lapse`, `was_never_made`, `take_a_create_back` | When a party goes by what its NoM node says: before it gives anything, for what ends a leg, and for what the chain does *not* have. Can a node on a branch that loses have it give something, or stop too early? Can the limits leave a party waiting for good? The reasons are in the assumptions of `docs/SAFETY.md`. This is new since #243. Agents that reviewed it found several faults, which are repaired, and no independent person has looked at it. |
| 5 | `src/session/journal.rs`, `src/peer/envelope.rs`, `src/peer/call.rs`, `src/runtime/keystore.rs` | Can a crash lose a decision that is already out? Does a signature cover all that the receiver relies on? Can a nonce or a key be used twice? Can anybody but the peer have the messages read out with a call? |
| 6 | `src/runtime/older.rs`, `adopt.rs`, `reclaim.rs`, `refund_by_hand` in `funding.rs`, and `repair` in `src/session/journal.rs` | What a party does with a directory that is old, damaged or lost. Can `run` go on from an old one without noticing? Can `adopt` take a Create that is not the session's, or have Alice unlock an entry when Bob cannot answer? Can one of these commands lose what another would have got back? |

After these come the modules that get a send confirmed in time: `src/runtime/outbid.rs`, `trial.rs`, `bump.rs`, `relay.rs`, `funding.rs`, `spread.rs` and `seek.rs`. A fault there costs time, and time is what the deadlines in part 1 leave a party. Everything else is transport, commands and test aids. In the transport, `src/runtime/tcp.rs`, a message must not count as delivered before the peer has it, and nobody may hold up a round.

The adaptor signatures come from [`ptlc-crypto-core`](https://github.com/edgepillar/ptlc-crypto-core), at the revision in `Cargo.toml`. They need a review of their own.

## How to check a suspicion

```sh
cargo test --locked --offline                     # everything that needs no node, some minutes
python3 -I scripts/mutants.py --check             # whether each listed fault still applies
make demo-v1b                                     # a whole swap on a local devnet and regtest
```

- **Break something and see what notices.** `docs/MUTATION.md` says how, and lists the faults that no test catches.
- **Try an order of events** in the simulated world, where two real engines run against a model of both networks. `src/runtime/tests/world/trial.rs` has short examples. `PTLC_WORLD_RUNS=5000 cargo test --release --locked --lib whole_swaps_keep_to_the_rules` runs random ones.
- **Do not trust the models.** Several faults of the engine were hidden by a model that was simpler than a real node, and `docs/HISTORY.md` tells which. The live tests in `tests/devnet_*.rs` run against real ones.

## What is known

`docs/SAFETY.md` lists the limitations under "Known limitations". The largest are not in the engine: what a go-zenon node does with a block that comes in over its RPC, and that a peer with far more fused QSR can price an Unlock out. A report that shows one of them to be worse than described there is as welcome as a new one.

Please report a fault that could cost someone funds in private, through GitHub's "Report a vulnerability" if the repository offers it, and otherwise ask in an issue for a private channel without the details.
