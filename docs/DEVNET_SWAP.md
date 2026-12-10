# Running a v1a swap on a local devnet

`ptlc-swap` runs one side of a v1a NoM to NoM swap. Each side has its own process, keys, journal and node connection.

> **Local development networks and synthetic keys only.** The runtime refuses chain identifier 1. It also refuses a node whose chain identifier or genesis momentum differs from the agreement. Key custody is a plain file in the session directory. The core library still records application use as NO-GO.

## 1. Start a devnet

Use the upstream go-zenon devnet scripts in `test/devnet`. Colima shares only the home directory with its VM, so the go-zenon checkout must live under `$HOME`.

```sh
test/devnet/build-image.sh            # or FAST=1 for the fast variant
test/devnet/up.sh all-on              # or: up.sh fast
```

Both variants enforce the PTLC spork from genesis. The HTTP RPC endpoint is `http://127.0.0.1:35997`.

On some hosts, `all-on` stops producing momentums at height 2, while `fast` keeps producing. `fast` runs on libp2p from genesis. Its test constants shorten epochs, stakes and bridge timers, but do not touch the PTLC contract.

## 2. Create each party's keys

Each party needs a devnet account with fused plasma. The funder of each leg also needs that leg's token. Put the account's 32-byte Ed25519 seed, in hexadecimal, into a file with mode 0600, then run:

```sh
ptlc-swap keygen --dir alice --role alice --account-seed-file alice.seed > alice.card
ptlc-swap keygen --dir bob   --role bob   --account-seed-file bob.seed   > bob.card
```

`keygen` creates the session directory with mode 0700 and writes `keys-v1.json` with mode 0600. The keystore holds:
- the account seed;
- a fresh identity key for peer messages;
- a fresh BIP340 lock key for the leg this party funds;
- for Alice only, the adaptor secret `t`.

The card holds only the public half. The parties exchange cards before the offer.

## 3. Offer and accept

Alice writes the terms. Tokens are 20 hexadecimal digits, amounts are decimal strings in base units, and expiries are Unix seconds:

```json
{"chain_id": 69, "genesis": "<genesis momentum hash>", "confirmations": 1,
 "long":  {"token": "14e66318c6318c6318c6", "amount": "200000000",  "expiry": 1796860360},
 "short": {"token": "04066318c6318c6318c6", "amount": "3000000000", "expiry": 1796860240},
 "timing": {"confirm": 40, "skew": 10, "alice_window": 90, "bob_window": 40}}
```

```sh
ptlc-swap offer --dir alice --peer bob.card --terms terms.json
ptlc-swap run   --dir alice --rpc http://127.0.0.1:35997 --mailbox mail &
ptlc-swap accept --dir bob --peer alice.card --mailbox mail
ptlc-swap run   --dir bob   --rpc http://127.0.0.1:35997 --mailbox mail
```

- `offer` validates the agreement and starts Alice's journal. Alice's `run` signs the Offer and delivers it to the directory mailbox.
- `accept` waits for an Offer that names exactly Bob's keys and the keys on Alice's card, then starts Bob's journal.

### Over TCP

When the parties run on different hosts or containers, replace `--mailbox mail` with a listening address and the peer's address, in `accept` and in `run`:

```sh
ptlc-swap run    --dir alice --rpc http://127.0.0.1:35997 --listen 0.0.0.0:7701 --peer-address bob:7702 &
ptlc-swap accept --dir bob   --peer alice.card --listen 0.0.0.0:7702 --peer-address alice:7701
ptlc-swap run    --dir bob   --rpc http://127.0.0.1:35997 --listen 0.0.0.0:7702 --peer-address alice:7701
```

Each envelope travels as one JSON line. A message the peer cannot take yet stays queued and is sent on a later round. The signature on each envelope authenticates it, so the transport adds no authentication of its own.

## 4. What `run` does

`run` polls the node and the mailbox until the session requests nothing more and every payout is received. It prints each step. The timing rules come from the agreement:

| Rule | Value |
| --- | --- |
| Alice funds the long leg only before | `E_short - 2 * confirm - alice_window` |
| Bob funds the short leg only before | `E_short - confirm - alice_window` |
| Alice unlocks the short leg only before | `E_short - confirm - skew` |
| Each funder reclaims from | `expiry + skew` |
| Bob unlocks the long leg until | `E_long + skew` |

## 5. Stop and restart

The journal `session-v1.journal` records every decision before the runtime acts on it. If `run` is stopped, even with `kill -9`, run it again with the same arguments. On restart, it:
- replays the journal;
- delivers every journaled message again;
- republishes the exact bytes of every send it prepared and still needs.

It never signs a second block for the same step.

`ptlc-swap status --dir <dir>` prints a party's view of both legs.

## Live tests

`tests/devnet_nom.rs`, `tests/devnet_swap.rs` and `tests/devnet_crash.rs` are ignored integration tests against such a devnet. See their module documentation for the environment variables they read.

`tests/devnet_crash.rs` is the kill harness. It starts `run` with one of two test aids:
- `--abort-after-records N` aborts the process right after its N-th journal write;
- `--abort-after-prepared SEND`, for example `reclaim_short`, aborts it right after that send's bytes are journaled.

Either way the abort comes after a durable write and before the action that follows. The harness then starts `run` again and checks that every job still ends in settlement or in the expected refunds.
