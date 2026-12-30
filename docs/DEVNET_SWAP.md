# A swap on a devnet, step by step

This guide takes two people, Alice and Bob, through a swap with `ptlc-swap`. Each runs their own side: their own keys, their own directory, their own nodes. You can also play both on one machine.

- **NoM for NoM** (the profile v1a), for example 2 ZNN for 30 QSR: steps 1 to 7.
- **NoM for bitcoin** (v1b), for example 25 QSR for 0.002 BTC: the same steps, with what [Swaps for bitcoin](#swaps-for-bitcoin) adds.

If something has gone wrong already, go to [When something goes wrong](#when-something-goes-wrong). It begins with what cannot wait.

> **Local development networks and synthetic keys only.** The engine refuses Zenon's mainnet and Bitcoin's. It has had no independent review. The keys lie in a file, in plain text unless you seal it.

To see a swap without doing one, run `make demo-v1a` or `make demo-v1b` (`docs/LIVE_TESTS.md`). `docs/COMMAND_REFERENCE.md` has every detail that this guide leaves out.

## The words

| Word | What it is |
| --- | --- |
| **Momentum** | A block of Zenon's chain. One comes about every ten seconds. |
| **Plasma** | What a transaction on Zenon costs. An account gets it from QSR that is fused for it, or from proof of work. |
| **Entry** | Tokens that are locked in Zenon's PTLC contract. A **Create** makes it, the peer's **Unlock** takes it, and after its **expiry** the owner's **Reclaim** takes it back. |
| **Long** and **short** | What Alice locks is called long, since it stays locked longer. What Bob locks is short. With bitcoin, long is the bitcoin and short is the NoM entry. |
| **`t`** | Alice's secret. Her Unlock of Bob's entry shows it, and with it Bob takes what she has locked. |
| **`L`** | With bitcoin: the time from which on Alice can take hers back. |

Alice locks first, then Bob. Then Alice takes Bob's, which shows `t`, and Bob takes Alice's with it. If one of them stops on the way, the other gets their own back after the expiry.

**What each risks.** A party whose `run` goes on until the end gives nothing without getting the other's. But either can stop when the other has locked: Bob after Alice has, and Alice after Bob has. She can also wait with her Unlock until her deadline, and see first how the price moves. Nobody loses their funds by that, but they stay locked:

| Options of `terms` and `limits` | Bob's, at most | Alice's, at most |
| --- | --- | --- |
| NoM for NoM | 13 min | 15 min |
| NoM for NoM, `--confirm 1800` | 2 h 10 min | 3 h 40 min |
| for bitcoin on regtest | 13 min | 15 min |
| for bitcoin on signet | 2 h 12 min | 6 h 14 min |
| for bitcoin on signet, `--confirm 1800` | 3 h 40 min | 8 h 40 min |

The times count from the moment at which Alice makes the terms. Bitcoin comes back about an hour later than that, since its chain's own clock runs behind. A shorter `--start-within` makes all of them shorter by as much.

## 1. Agree

Agree on these before anybody runs a command. Both of you type the same numbers.

- **What each gives:** two sums, such as `2 ZNN` and `30 QSR`.
- **`--start-within`:** within how many seconds Alice has to lock hers. The default is 600. By then, both have to be done with steps 4 and 5.
- **`--confirm`:** how long one transaction on Zenon may take to be confirmed. The default is 40 seconds. That is right on your own devnet, and too short anywhere else: see [Choosing the options](#choosing-the-options).
- **With bitcoin,** also `--fee-sat`: what Bob's claim pays to the miners, out of the bitcoin that he gets. The default is 1,000.

Both need the same version of the engine.

## 2. Start a devnet

Go on with step 3 if one runs already. The scripts are go-zenon's own. They need Docker, and with Colima the checkout has to lie under your home directory:

```sh
git clone --branch dev https://github.com/zenon-network/go-zenon $HOME/go-zenon
cd $HOME/go-zenon
FAST=1 test/devnet/build-image.sh
test/devnet/up.sh fast
```

Its node answers at `http://127.0.0.1:35997`, and this guide uses that address. The PTLC contract is there from the start.

## 3. Make the keys

Each of you needs an account on Zenon that nothing else uses until the swap is over, and a file with its seed. The devnet's accounts 1 and 3 have funds. The first is Alice's here, and the second Bob's:

```sh
umask 077
sed -n 's/.*devMnemonic *= *"\([^"]*\)".*/\1/p' $HOME/go-zenon/cmd/devnet-keygen/main.go > mnemonic
ptlc-swap devnet-seed --mnemonic-file mnemonic --index 1 --out alice.seed
ptlc-swap devnet-seed --mnemonic-file mnemonic --index 3 --out bob.seed
```

An account of your own does as well: put its Ed25519 seed into the file, as 64 hexadecimal digits, and `chmod 600` it.

**Fuse at least 1,000 QSR for each account.** Without that, each transaction needs proof of work, which can take minutes, and a peer can hold yours up for little money. On a new devnet, only account 1 has plasma, so it fuses for the other:

```sh
ptlc-swap devnet-fuse --rpc http://127.0.0.1:35997 --sponsor-seed-file alice.seed --for-seed-file bob.seed --qsr 1000
```

Now make a directory with new keys for this swap, and a card for the other:

```sh
ptlc-swap keygen --dir alice --role alice --account-seed-file alice.seed > alice.card
ptlc-swap keygen --dir bob   --role bob   --account-seed-file bob.seed   > bob.card
```

- **Send each other the cards.** They have nothing secret in them. But whoever can change a card on its way can take the other's place, so compare them over a second channel.
- **The directory is secret.** It has your keys and your account's seed. To seal them with a passphrase, see [The keystore](COMMAND_REFERENCE.md#the-keystore).
- **Every swap needs a new directory.** Never use one twice: after a swap, the other knows Alice's `t`.

## 4. Write down what you agreed on

Alice writes the terms, and Bob his limits. The clock of `--start-within` starts now:

```sh
ptlc-swap terms  --give "2 ZNN"  --get "30 QSR" --rpc http://127.0.0.1:35997 > terms.json
ptlc-swap limits --give "30 QSR" --get "2 ZNN" > bob.limits
```

Bob does not send his limits to Alice. They protect him: `accept` refuses an offer in which he gives more, gets less, stays locked for longer or has less time to answer. They do not compare every number with hers. If she took a shorter `--confirm` than he did, for example, he may still accept.

## 5. Begin

Alice offers and starts her side, and Bob accepts and starts his. Here they send their messages through a directory that both can write to:

```sh
ptlc-swap offer --dir alice --peer bob.card --terms terms.json > alice.agreement
nohup ptlc-swap run --dir alice --rpc http://127.0.0.1:35997 --mailbox mail > alice.log 2>&1 &

ptlc-swap accept --dir bob --peer alice.card --expect bob.limits --mailbox mail > bob.agreement
nohup ptlc-swap run --dir bob --rpc http://127.0.0.1:35997 --mailbox mail > bob.log 2>&1 &
```

`offer` and `accept` tell you in words what you give, what you get, and when yours comes back if the other stops. **Read that before you start `run`.** Until then nothing is locked.

**Now copy your directory to another disk.** Alice does that right after `offer`, and Bob right after `accept`:

```sh
cp -Rp bob /path/on/another/disk/bob-copy
```

- **Not earlier.** A copy from right after `keygen` has the keys and not the agreement. If the directory is then lost, Bob may be unable to answer Alice in time, and she gets both.
- **Keep the files with it:** `terms.json` or `bob.limits`, both cards, the agreement and the log.
- **The copy is as secret as the directory.** You need it only if you lose the directory. Never start `run` from it otherwise.

Start `run` within the time that `offer` or `accept` has named. Alice hears nothing of Bob until his goes.

If you are on two machines, use TCP in place of the mailbox. Give each `run`, and `accept`, your own address and that of the other:

```sh
ptlc-swap run --dir alice --rpc http://127.0.0.1:35997 --listen 0.0.0.0:7701 --peer-address bob.example:7702
```

`--accept-from IP` closes connections from anybody else.

## 6. Let `run` go on

`run` does everything from here. Before each lock, it checks what the other has done. Keep it going until it says `done`:

- **Keep the computer awake and connected.** If it sleeps, your side stops, and the other's does not.
- **`run` ends with its terminal,** hence the `nohup` above. `tmux` does as well.
- **Nothing starts it again after a reboot.** Do that yourself, at once, with the same command.

`status` tells you where you are, also while `run` goes on:

```text
$ ptlc-swap status --dir bob
Bob: long not taken, short open (agreement 6c1c...)
  run:  a process holds this session
  next: watches the short entry
  next: looks for the peer's Unlock of the short entry
  sent: Create of the short entry 5252..., confirmed
  time: Unlock of the long entry has to be confirmed before 2026-12-23 09:47:00 UTC (in 6 min 10 s)
  time: Reclaim of the short entry goes out from 2026-12-23 09:45:10 UTC on (in 4 min 20 s), unless the peer has taken the entry
```

If it says `STOPPED, with funds at stake`, start `run` now, and ask questions later.

A swap in which both are quick takes about a minute, and a few more without fused QSR.

## 7. Afterwards

- `run` ends with `long redeemed, short redeemed, done`. Then each has what the other had locked.
- `reclaimed` in place of `redeemed` means that its owner has it back.
- If `run` ends with the error `the swap is over, and the peer took what this party had locked`, look at your account: you may have lost that.
- `ptlc-swap recheck --dir bob --rpc http://127.0.0.1:35997` looks whether the chain still has everything that `run` relied on. Do that an hour later, say. If it names something as `lost`, the chain has been reorganized more deeply than you had agreed to allow for: look at your account, and wait before you count on what you got.
- Keep the directory until then. Delete the seed files, or keep them offline.

## Swaps for bitcoin

Alice gives the bitcoin, and Bob the tokens. In addition to all of the above, you need Bitcoin Core 28.0 or later with `-txindex=1`, on regtest or signet. This starts one on regtest with a wallet for each of you, and finds a block every two seconds:

```sh
mkdir -p $HOME/swap-btc
btc() { bitcoin-cli -regtest -datadir=$HOME/swap-btc "$@"; }
bitcoind -regtest -datadir=$HOME/swap-btc -txindex=1 -fallbackfee=0.0001 -daemonwait
btc createwallet alice
btc createwallet bob
ALICE_ADDRESS=$(btc -rpcwallet=alice getnewaddress "" bech32m)
BOB_ADDRESS=$(btc -rpcwallet=bob getnewaddress "" bech32m)
btc generatetoaddress 101 $ALICE_ADDRESS
while sleep 2; do btc generatetoaddress 1 $ALICE_ADDRESS > /dev/null; done &
```

Without `-fallbackfee`, Alice's wallet cannot pay for her funding on regtest. Without new blocks, the swap stands still, and after a while each gets their own back only once blocks come again.

What is different in the steps:

- **Step 3.** `keygen` also takes `--bitcoin-address`, an address of your own wallet that begins with `bcrt1p` (`tb1p` on signet). Bob gets the bitcoin there, and Alice gets hers back there. After it has made the card, it cannot be changed.
- **Step 4.** `terms` asks the Bitcoin node too, and `limits` needs to know the network:

  ```sh
  COOKIE=$HOME/swap-btc/regtest/.cookie
  ptlc-swap terms  --give "0.002 BTC" --get "25 QSR" --rpc http://127.0.0.1:35997 \
                   --bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie $COOKIE > terms.json
  ptlc-swap limits --give "25 QSR" --get "0.002 BTC" --bitcoin-network regtest > bob.limits
  ```

- **Step 5.** `run` needs the Bitcoin node, and Alice's needs her wallet:

  ```sh
  nohup ptlc-swap run --dir alice --rpc http://127.0.0.1:35997 --mailbox mail \
      --bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie $COOKIE --bitcoin-wallet alice > alice.log 2>&1 &
  nohup ptlc-swap run --dir bob --rpc http://127.0.0.1:35997 --mailbox mail \
      --bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie $COOKIE > bob.log 2>&1 &
  ```

- **On signet,** Bob should also use `--bitcoin-wallet bob --bump-feerate N`: see below.
- **Alice leaves the funding alone.** She must not replace it in her wallet, for example with `bumpfee`: Bob then cannot take it, and `run` does not know it.

Bob gets the sum less `--fee-sat`. Alice pays the fee of her funding on top. `docs/SIGNET_RUNBOOK.md` is about a swap on public signet.

## Choosing the options

**`--confirm`, for both.** If your transaction takes longer than this, you can lose what you lock. If the number is large, funds can stay locked for longer.

| Where | `--confirm` |
| --- | --- |
| Your own devnet | 40, the default. The least is 20. |
| Any other network, with a peer you trust | 300 |
| Any other network, with a stranger | 1800, or more |

A node hands your transaction only to the nodes that it is connected to, and only one that makes momentums, a pillar, can confirm it. In a model with one pillar of four connected, 40 seconds cost Alice both sums in 58 of 1,200 swaps. And whoever wants to hold a transaction back has to pay for each momentum of the time that you allow for. `docs/SAFETY.md` has the numbers (Known limitations).

**`--start-within`, for both.** It is long enough if both of you can finish steps 4 and 5 in it. If it is too short, the swap does not take place, and nobody loses anything.

**Of `run`, each for themselves:**

| Option | When | What to give | If you leave it out |
| --- | --- | --- | --- |
| `--also-rpc URL,...` | Always, but on your own devnet | One or two nodes of other people, which do not depend on yours | If your node has no pillar among its peers, your transactions stay where they are. That can cost you both sums. You need not trust these nodes. |
| `--min-unlock-price N` | With a peer you do not trust | 20, which takes about 1,000 fused QSR | `run` begins with any price. A peer needs at least 500 times `N` fused QSR to hold your Unlock back. If yours pays less, `run` waits and says how much QSR is enough. |
| `--bump-feerate N` | With bitcoin, on signet | What `estimatesmartfee 2` says, in sat/vB, and at least 10. It needs `--bitcoin-wallet`. | If blocks get full, Bob's claim can come too late, and Alice takes the bitcoin back after she has had his tokens. |
| `--bump-max-sat N` | With `--bump-feerate` | The most that you want to pay | **Up to half of the bitcoin can go into fees.** |

## When something goes wrong

### `run` has stopped

Start it again with the same command, at once. It goes on where it was, also after `kill -9` or a power cut. `ptlc-swap status --dir DIR` says until when it is of use.

If it stops again, it says why. What it says about nodes, wallets and files, you can put right while the times go on.

### You want to call it off

Until your `run` has printed `prepared CreateLong`, `prepared CreateShort` or `prepared FundBitcoin`, nothing of yours is locked. Stop it, and do not start it again. If the other has locked theirs already, it comes back to them after the expiry.

After that line it is too late: keep `run` going. If the other stops too, it takes yours back by itself.

### The other has gone

Keep `run` going. It takes yours back once the time has come, and `status` says when that is. Do not stop it before: the other may come back and take yours, and then only a `run` that goes on takes theirs.

### A lost directory

The disk is gone, or the directory was deleted. **If the directory still exists somewhere, use that one, and nothing else of this section.**

#### You are Bob

**You may have only minutes.** Alice's side does not know that you are gone, and takes your tokens as agreed. You have to answer her before her own lock expires.

1. **Take your copy.** If it is from after `accept`, go to 2. If it has only the keys, accept once more, with the same files and the same mailbox or addresses:

   ```sh
   ptlc-swap accept --dir bob-copy --peer alice.card --expect bob.limits --mailbox mail
   ```

   This works only while Alice's `run` goes on, and until your time to lock is over. Compare the number of the agreement with the one in `bob.agreement`. If it is another one, stop: `run` would lock a second time.
2. **Start `run` from the copy,** with the options that you had. It locks nothing if you have locked already. It ends with an error that names your lock: `block`, and 64 digits. If it goes on instead, you had locked nothing, or this copy knows of it, and all is well.
3. **Take that lock for this copy's own:**

   ```sh
   ptlc-swap adopt --dir bob-copy --rpc http://127.0.0.1:35997 --entry THE_64_DIGITS
   ```

4. **Start `run` from the copy again,** at once, and keep it going. If it says that it waits for a message from Alice, ask her to keep her `run` going.
5. **At the end, look at your account.** `run` may name the end wrongly.

If `accept` says that the time for Bob to fund has already passed, there is no way to answer her. Your tokens come back after the expiry, unless she has taken them: go on as Alice does below, with `reclaim`.

#### You are Alice, and gave tokens

You cannot finish the swap, and Bob cannot take yours unless you have shown `t`. After the expiry, take them back. Any copy will do, also one with only the keys:

```sh
ptlc-swap reclaim --dir alice-copy --rpc http://127.0.0.1:35997 --entry THE_64_DIGITS
```

- **The 64 digits** are in the log: `prepared CreateLong`. Without a log, start `run` from the copy, if that is from after `offer`: it ends and names them. Or [ask a node](#the-number-of-an-entry).
- **Too early,** the command says from when on it works, and ends. Start it again then.
- **It stays** until the account has the tokens. If it is stopped, start it again.
- **If the entry is gone,** Bob has taken it, after your Unlock. Then his tokens are on their way to your account, and any wallet with its seed can receive them.

#### You are Alice, and gave bitcoin

From `L` on, take it back. You need the id of the transaction that locked it: `prepared FundBitcoin` in the log, or the newest payment in your wallet (`bitcoin-cli -rpcwallet=alice listtransactions`).

```sh
ptlc-swap refund --dir alice-copy --funding TXID --bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie $COOKIE
```

If the copy has only the keys, add the files of your offer: `--terms terms.json --peer bob.card`. Too early, the command says what it waits for, and ends.

**Never make a new offer from such a copy** to go on with the swap. If `t` is out, it is Bob's for nothing.

#### The number of an entry

It is the hash of the block that made it. Ask any node for the account's last calls of the PTLC contract. The one you look for has your sum, in base units (2 ZNN are 200000000):

```sh
curl -s -H 'Content-Type: application/json' http://127.0.0.1:35997 \
     -d '{"jsonrpc":"2.0","id":1,"method":"ledger.getAccountBlocksByPage","params":["YOUR_z1_ADDRESS",0,50]}' |
python3 -c '
import json, sys
for block in json.load(sys.stdin)["result"]["list"]:
    if block["toAddress"] == "z1qxemdeddedxptlcxxxxxxxxxxxxxxxxx6lqady" and block["amount"] != "0":
        print(block["hash"], block["amount"], block["token"]["symbol"])'
```

`ptlc-swap card --dir COPY` shows your address.

#### The directory turns up again

If you have used `adopt` or `reclaim` since, never start `run` from the old one again.

### `run` says that this is an older copy

It has found a lock that its journal does not know. If you have a newer directory, use that. If not, this is [a lost directory](#a-lost-directory): go on at step 3 if you are Bob.

### The journal is damaged

`run` says so and names `repair`:

```sh
ptlc-swap repair --dir bob
```

It takes off what is damaged, and keeps the damaged file. Then start `run` at once. The directory is now an older copy. If `run` ends and names a lock, go on as with [a lost directory](#a-lost-directory).

### The disk is full

`run` goes on with what it has written down already, and says each minute what waits. Make room at once: no deadline waits for you.

### `run` says that it waits

| It says | Do |
| --- | --- |
| `no proof of work for difficulty ...` | Nothing: it goes on searching. Fused QSR avoids it. |
| `no momentum has taken it yet` | Your node has no pillar among its peers. Connect it to one, or stop `run` and start it again with the `--rpc` of another node. |
| the node's newest momentum is too old | Look whether the node has peers and is synced, and whether your clock is right. |
| the account cannot pay more | Fuse more QSR for it. |
| Bob may have missed the peer's Unlock | Stop `run` at once, and start it with the `--rpc` of another node. |

### The wallet has replaced the funding

After `L`, stop `run`, and use `refund` with the TXID that `run` has named, as [above](#you-are-alice-and-gave-bitcoin).

### A new version of the engine

Finish the swap with the old one if you can. If you cannot, stop `run`, replace the program, and start it again with the same command. Never go back to the older version after that.
