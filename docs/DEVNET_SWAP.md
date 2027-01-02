# A swap on a devnet, step by step

This guide takes two people, Alice and Bob, through a swap with `ptlc-swap`. Each runs their own side: their own keys, their own directory, their own nodes. You can also play both on one machine.

- **NoM for NoM** (the profile v1a), for example 2 ZNN for 30 QSR: steps 1 to 7.
- **NoM for bitcoin** (v1b), for example 25 QSR for 0.002 BTC: the same steps, with what [Swaps for bitcoin](#swaps-for-bitcoin) adds.
- **Each at their own machine:** the same steps, with what [On two machines](#on-two-machines) changes.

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

**What each risks.** A party whose `run` goes on until the end gives nothing without getting the other's. But either can stop when the other has locked: Bob after Alice has, and Alice after Bob has. She can also wait with her Unlock until her deadline, and see first how the price moves. That costs the other nothing but the fees and time. This is how long yours can stay locked, from the moment at which Alice makes the terms:

| Options of `terms` and `limits` | Bob's, at most | Alice's, at most |
| --- | --- | --- |
| NoM for NoM | 13 min | 15 min |
| NoM for NoM, `--confirm 300` | 30 min | 45 min |
| NoM for NoM, `--confirm 1800` | 2 h 10 min | 3 h 40 min |
| for bitcoin on regtest | 13 min | 15 min |
| for bitcoin on signet | 2 h 12 min | 6 h 14 min |
| for bitcoin on signet, `--confirm 1800` | 3 h 40 min | 8 h 40 min |

On signet, Alice's bitcoin comes back about an hour later than that, since the chain's own clock runs behind. A shorter `--start-within` makes all of them shorter by as much.

## Before you begin

Both build the same version of the engine, with Rust 1.90 or later. `git log -1` says which one you have:

```sh
git clone https://github.com/edgepillar/ptlc-swap-engine $HOME/ptlc-swap-engine
cd $HOME/ptlc-swap-engine && git log -1 --format=%H
cargo build --release --locked
export PATH="$HOME/ptlc-swap-engine/target/release:$PATH"
```

In each new terminal, set `PATH` again.

## 1. Agree

Agree on these before anybody runs a command. Both of you type the same numbers.

- **What each gives:** two sums, such as `2 ZNN` and `30 QSR`.
- **`--start-within`:** within how many seconds Alice has to lock hers. The default is 600. By then, both have to be done with steps 4 and 5.
- **`--confirm`:** how long one transaction on Zenon may take to be confirmed. The default is 40 seconds. That is right on your own devnet, and too short anywhere else: see [Choosing the options](#choosing-the-options).
- **With bitcoin,** also `--fee-sat`: what Bob's claim pays to the miners, out of the bitcoin that he gets. If Alice takes hers back instead, that pays the same. The default is 1,000.
- **On any network but your own,** also `--confirmations`, and with bitcoin `--bitcoin-confirmations`: see [Choosing the options](#choosing-the-options).

## 2. Start a devnet

Go on with step 3 if one runs already, also if it runs [on the other's machine](#on-two-machines). The scripts are go-zenon's own. They need Docker, and with Colima the checkout has to lie under your home directory:

```sh
git clone --branch dev-0.0.x https://github.com/zenon-network/go-zenon $HOME/go-zenon
cd $HOME/go-zenon
FAST=1 test/devnet/build-image.sh
test/devnet/up.sh fast
```

If `test/devnet` is not there, the checkout is on another branch: `dev` was renamed to `dev-0.0.x` at the end of 2026, and is another node now. Make a new clone then.

Its node answers at `http://127.0.0.1:35997`, and this guide uses that address. The PTLC contract is there from the start.

## 3. Make the keys

Begin in a new folder for each swap, and stay in it. The commands below write files that you may need later, and a second swap in the same folder would overwrite them:

```sh
umask 077
mkdir swap-1 && cd swap-1
```

Each of you needs an account on Zenon that nothing else uses until the swap is over, and a file with its seed. The devnet's accounts 1 and 3 have funds. The first is Alice's here, and the second Bob's:

```sh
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

- **Send each other the cards.** They have nothing secret in them. But whoever can change a card on its way can take the other's place. So both of you run `shasum -a 256 alice.card bob.card`, and compare the results over the telephone, for example.
- **The directory is secret.** It has your keys and your account's seed. To seal them with a passphrase, see [The keystore](COMMAND_REFERENCE.md#the-keystore).
- **Every swap needs a new directory.** Never use one twice: after a swap, the other knows Alice's `t`.
- **Never run `keygen` again with the same output file.** It refuses to, but your shell has emptied the file by then. `card --dir DIR` prints the card again.

## 4. Write down what you agreed on

Alice writes the terms, and Bob his limits. The clock of `--start-within` starts now:

```sh
ptlc-swap terms  --give "2 ZNN"  --get "30 QSR" --rpc http://127.0.0.1:35997 > terms.json
ptlc-swap limits --give "30 QSR" --get "2 ZNN" > bob.limits
```

Bob does not send his limits to Alice. They protect him: `accept` refuses an offer in which he gives more, gets less, stays locked for longer or has less time to answer. They do not compare every number with hers. If she took a shorter `--confirm` than he did, for example, he may still accept.

## 5. Begin

You send each other messages through a directory that both can write to, here `mail`. First Alice:

```sh
ptlc-swap offer --dir alice --peer bob.card --terms terms.json > alice.agreement
```

It says in words what you give, what you get, and when yours comes back if the other stops. **Read that. Nothing is locked until you start `run`.** If a sum or a time is wrong, do not start it: begin again at step 3, with a new directory. Otherwise copy the directory to another disk. Give each swap its own name:

```sh
ptlc-swap backup --dir alice --to /path/on/another/disk/swap-1-alice
```

If that ends with an error, do what it says before you go on. Then start:

```sh
nohup ptlc-swap run --dir alice --rpc http://127.0.0.1:35997 --mailbox mail >> alice.log 2>&1 &
echo $! > alice.pid
```

Now she tells Bob, and he does the same. `accept` waits up to two minutes for her offer, so her `run` has to be going. If it ends without one, nothing has begun: say so to Alice, and run it again with the same directory.

```sh
ptlc-swap accept --dir bob --peer alice.card --expect bob.limits --mailbox mail > bob.agreement
```

Only then:

```sh
ptlc-swap backup --dir bob --to /path/on/another/disk/swap-1-bob
```

And only once that has made the copy:

```sh
nohup ptlc-swap run --dir bob --rpc http://127.0.0.1:35997 --mailbox mail >> bob.log 2>&1 &
echo $! > bob.pid
```

**The copy is for one case only:** that you lose the directory.

- **It needs a name of its own,** so that you do not find an older swap there in an emergency. `backup` refuses a name that is taken. `cp -R` puts the copy into the folder that is there.
- **It has to be from after `offer` or `accept`.** `backup` refuses a directory in which no swap has begun. A copy that you made with `cp` right after `keygen` has the keys and not the agreement. That costs time when you have none, and it needs `terms.json` or `bob.limits` and both cards.
- **It is as secret as the directory.** Never start `run` from it while the directory exists.

**Keep the file with the agreement too.** If the other loses everything but the keys, it can be what gets theirs back. If you type `offer` or `accept` a second time, it refuses, but your shell has emptied the file by then. `ptlc-swap agreement --dir DIR` prints it again.

Start `run` within the time that `offer` or `accept` has named. Alice locks nothing before Bob's has started.

If you do not share a machine, see [On two machines](#on-two-machines) for what takes the place of `--mailbox mail`.

## 6. Let `run` go on

`run` does everything from here. Before each lock, it checks what the other has done. Keep it going until it says `done`:

- **Keep the computer awake and connected.** If it sleeps, your side stops, and the other's does not.
- **`run` ends with its terminal,** hence the `nohup` above. `tmux` does as well.
- **Nothing starts it again after a reboot.** Do that yourself, at once, with the same command, and write its number into the `.pid` file again.
- **Leave the directory alone.** If you delete or move it while `run` goes on, `run` can do nothing more. That is [a lost directory](#a-lost-directory), even if the process is still there.

**Watch the log:** `tail -f bob.log` shows what `run` does, and what holds it up, such as a node that does not answer. Ctrl-C ends only the watching.

`status` tells you where you are, also while `run` goes on. It asks no node:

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

- `open` and `not taken` are both normal until the end. What has ended is `redeemed` or `reclaimed`.
- If `run:` says `STOPPED, with funds at stake`, start `run` now, and ask questions later.

A swap in which both are quick takes about two minutes, and a few more without fused QSR. The last of them goes by after both have been paid: `run` ends once that is certain to stay.

## 7. Afterwards

- `run` ends with `long redeemed, short redeemed, done`. Then each has what the other had locked.
- `reclaimed` in place of `redeemed` means that its owner has it back.
- `long not funded, short not funded, done` means that the swap did not take place, and nobody lost anything. In a copy, it only means that the copy is from before the lock: see [a lost directory](#a-lost-directory).
- If `run` ends with the error `the swap is over, and the peer took what this party had locked`, look at your account: you may have lost that. `ptlc-swap balance --dir bob --rpc http://127.0.0.1:35997` says what it has, what is on its way to it, and what it has locked. With bitcoin, ask your wallet: `btc -rpcwallet=bob getbalances`.
- `ptlc-swap recheck --dir bob --rpc http://127.0.0.1:35997`, with bitcoin also with `--bitcoin-rpc` and `--bitcoin-cookie`, looks whether the chain still has everything that `run` relied on. Do that an hour later, say. If it names something as `lost`, the chain has been reorganized more deeply than you had agreed to allow for: look at your account, and wait before you count on what you got.
- Keep the directory until then.
- **What you got is in the account of this swap.** If that account is only for the swap, its seed is the only key to what you got. Delete the directory, the seed file and `mnemonic` only once you have the seed somewhere else, or have moved the tokens.

## Swaps for bitcoin

Alice gives the bitcoin, and Bob the tokens. In addition to all of the above, you need Bitcoin Core 28.0 or later with `-txindex=1`, on regtest or signet. This starts one on regtest with a wallet for each of you and one for a miner, who finds a block every two seconds:

```sh
export SWAP_BTC=$HOME/swap-btc COOKIE=$HOME/swap-btc/regtest/.cookie
mkdir -p $SWAP_BTC
btc() { bitcoin-cli -regtest -datadir=$SWAP_BTC "$@"; }
bitcoind -regtest -datadir=$SWAP_BTC -txindex=1 -fallbackfee=0.0001 -listen=0 -daemonwait
btc createwallet alice
btc createwallet bob
btc createwallet miner
ALICE_ADDRESS=$(btc -rpcwallet=alice getnewaddress "" bech32m)
BOB_ADDRESS=$(btc -rpcwallet=bob getnewaddress "" bech32m)
MINER_ADDRESS=$(btc -rpcwallet=miner getnewaddress "" bech32m)
btc generatetoaddress 1 $ALICE_ADDRESS
btc generatetoaddress 100 $MINER_ADDRESS
while btc generatetoaddress 1 $MINER_ADDRESS > /dev/null; do sleep 2; done &
```

- **Without `-fallbackfee`,** Alice's wallet cannot pay for her funding on regtest.
- **Without new blocks,** the swap stands still. The loop ends when the node does.
- **In another terminal,** set `SWAP_BTC`, `COOKIE` and `btc` again.
- **After a reboot,** do that and start the node again. Then `btc loadwallet alice`, `btc loadwallet bob` and `btc loadwallet miner`, set the miner's address again, and start the loop. After that, start `run` again.
- **At the end,** `btc stop` stops both.

What is different in the steps:

- **Step 3.** `keygen` also takes an address of your own wallet, one that begins with `bcrt1p` (`tb1p` on signet). Bob gets the bitcoin there, and Alice gets hers back there. The swap knows no other address, so have a backup of that wallet.

  ```sh
  ptlc-swap keygen --dir alice --role alice --account-seed-file alice.seed --bitcoin-address $ALICE_ADDRESS > alice.card
  ptlc-swap keygen --dir bob   --role bob   --account-seed-file bob.seed   --bitcoin-address $BOB_ADDRESS   > bob.card
  ```

- **Step 4.** `terms` asks the Bitcoin node too, and `limits` needs to know the network:

  ```sh
  ptlc-swap terms  --give "0.002 BTC" --get "25 QSR" --rpc http://127.0.0.1:35997 \
                   --bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie $COOKIE > terms.json
  ptlc-swap limits --give "25 QSR" --get "0.002 BTC" --bitcoin-network regtest > bob.limits
  ```

- **Step 5.** `run` needs the Bitcoin node, and Alice's needs her wallet:

  ```sh
  nohup ptlc-swap run --dir alice --rpc http://127.0.0.1:35997 --mailbox mail \
      --bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie $COOKIE --bitcoin-wallet alice >> alice.log 2>&1 &
  echo $! > alice.pid
  nohup ptlc-swap run --dir bob --rpc http://127.0.0.1:35997 --mailbox mail \
      --bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie $COOKIE >> bob.log 2>&1 &
  echo $! > bob.pid
  ```

- **On signet,** Bob should also use `--bitcoin-wallet bob --bump-feerate N`: see below.
- **Alice leaves the funding alone.** She must not replace it in her wallet, for example with `bumpfee`: Bob then cannot take it, and `run` does not know it.

Bob gets the sum less `--fee-sat`. Alice pays the fee of her funding on top. `docs/SIGNET_RUNBOOK.md` is about a swap on public signet.

## On two machines

Only one of you needs a machine that the other can connect to. Here that is Alice, and the devnet runs on hers. Bob needs an account on it for `ssh`, and does not do step 2. If it is the other way round, the one who can be reached has `--listen` in each command below, and the other has `--peer-address`.

Before step 3, **Bob opens a tunnel** in a terminal of its own, and leaves it open until the swap is over. `alice.example` is Alice's machine:

```sh
while true; do
  ssh -N -o ServerAliveInterval=15 -o ExitOnForwardFailure=yes \
      -L 35997:127.0.0.1:35997 -L 7701:127.0.0.1:7701 alice.example
  sleep 2
done
```

Alice's node then answers him at the address that this guide uses, and so does her `run`. If the connection is lost, the loop opens it again. Until then, Bob's `run` can do nothing for him: it is as if his node were down. While her `run` does not go on, the terminal fills with `open failed: connect failed: Connection refused`. That is nothing to worry about. To end the loop, press Ctrl-C twice.

What is different in the steps:

- **Step 3.** Each makes their own card, and sends it to the other. For `mnemonic`, Bob needs only the `git clone` of step 2. Alice can make `bob.seed` in the same way as he does, for `devnet-fuse`: everybody knows the devnet's accounts.
- **Step 5.** In place of `--mailbox mail`, Alice's `run` has `--listen 127.0.0.1:7701`. Bob's `accept` and `run` have `--peer-address 127.0.0.1:7701`, and so has `adopt` if he ever needs it.
- **Step 7.** `recheck` needs the tunnel again.
- **With bitcoin,** only Alice starts Bitcoin Core, and does so before Bob goes on. His tunnel also has `-L 18443:127.0.0.1:18443`. He copies the cookie, which is a new one each time that the node starts, and gets his address:

  ```sh
  scp alice.example:swap-btc/regtest/.cookie . && export COOKIE=$PWD/.cookie
  BOB_ADDRESS=$(bitcoin-cli -regtest -rpccookiefile=$COOKIE -rpcwallet=bob getnewaddress "" bech32m)
  ```

Mind these:

- **This is for trying it out with somebody you trust.** Bob takes the word of Alice's nodes for what is on the chains, and with the cookie he can spend out of her wallet. In earnest, each has nodes of their own, and the tunnel has only `-L 7701:127.0.0.1:7701`.
- **Both clocks have to be right.** Let the systems set them.
- **Without `ssh`,** Alice's `run` can have `--listen 0.0.0.0:7701`, and Bob's commands `--peer-address alice.example:7701`. Her router has to let that port through, and `--accept-from IP`, with his address, closes connections from anybody else. The messages are signed, so nobody can change them. But they are not encrypted: whoever reads along learns who swaps what with whom.

## Choosing the options

**`--confirm`, for both.** If your transaction takes longer than this, you can lose what you lock. If the number is large, funds can stay locked for longer.

| Where | `--confirm` |
| --- | --- |
| Your own devnet | 40, the default. The least is 20. |
| Any other network, with a peer you trust | 300 |
| Any other network, with a stranger | 1800, or more |

A node hands your transaction only to the nodes that it is connected to, and only one that makes momentums, a pillar, can confirm it. In a model with one pillar of four connected, and a Bob who locks at the last moment, 40 seconds cost Alice both sums in 58 of 1,200 swaps, and 80 seconds in none. And whoever wants to hold a transaction back has to pay for each momentum of the time that you allow for. `docs/SAFETY.md` has the numbers (Known limitations).

**`--confirmations` and `--bitcoin-confirmations`, for both.** So many momentums or blocks have to come on top before a transaction counts. A chain can lose its newest ones. The defaults, 1 and 2, are for your own devnet and regtest. Elsewhere take at least 6 momentums, and on signet at least 2 blocks, or more if you can wait. The times above grow with them.

**`--start-within`, for both.** It is long enough if both of you can finish steps 4 and 5 in it. If it is too short, the swap does not take place, and nobody loses anything.

**Of `run`, each for themselves:**

| Option | When | What to give | If you leave it out |
| --- | --- | --- | --- |
| `--also-rpc URL,...` | Always, except on your own devnet | One or two nodes of other people, which do not depend on yours | If your node has no pillar among its peers, your transactions stay where they are. That can cost you both sums. You need not trust these nodes. |
| `--min-unlock-price N` | With a peer you do not trust. Bob does not need it if he gets bitcoin. | 20, which takes about 1,000 fused QSR | `run` begins with any price. To hold back an Unlock that pays 20 times the least price, a peer needs 10,000 fused QSR or more. Someone who has that can still do it, and gets them back: keep a swap with a stranger small. If yours pays less than `N`, `run` waits and says how much QSR is enough. |
| `--bump-feerate N` | With bitcoin, on signet | A feerate in sat/vB: what `estimatesmartfee 2` says, times 100,000, and at least 10. It needs `--bitcoin-wallet`. | If blocks get full, Bob's claim can come too late, and Alice takes the bitcoin back after she has had his tokens. |
| `--bump-max-sat N` | With `--bump-feerate` | The most that you want to pay | **Up to half of the bitcoin can go into fees.** |

## When something goes wrong

### `run` has stopped

Start it again with the same command, at once. It goes on where it was, also after `kill -9` or a power cut. `ptlc-swap status --dir DIR` says until when it is of use.

If it stops again, it says why. What it says about nodes, wallets and files, you can put right while the times go on.

### You want to call it off

1. **Stop your `run` first:** `kill $(cat alice.pid)`, or `bob.pid`. It could lock while you read on.
2. **Then ask `status`,** and read the line `run:` first. If a process still holds the session, `run` has not stopped: find it with `ps ax | grep "ptlc-swap run"`, and stop it. If nothing holds it, and yours is `not funded`, nothing of yours is locked. Do not start `run` again.
3. **If it says `STOPPED, with funds at stake`,** it is too late: start `run` again, and keep it going. If the other stops too, it takes yours back by itself.

**Tell the other at once.** Bob can still accept an offer that lies in the mailbox, and then waits in vain until the time to lock is over. His `run` ends by itself then.

What the other has locked already comes back to them after the expiry, if they keep their `run` going.

### The other has gone

Keep `run` going. It takes yours back once the time has come, and `status` says when that is. Do not stop it before: the other may come back and take yours, and then only a `run` that goes on takes theirs.

### A lost directory

The disk is gone, or the directory was deleted. **If it still exists somewhere, use that one, and nothing else of this section.** If your `run` still goes on without it, stop it, with `kill $(cat bob.pid)` or `alice.pid`: it can do nothing more.

**Alice must never make a new offer from a copy,** to go on or to begin anew. Bob may know `t`, and then the new one is his for nothing.

Work with a second copy, and leave the first one as it is. Take the copy of **this** swap, here the third. Alice calls hers `alice-copy`:

```sh
ptlc-swap backup --dir /path/on/another/disk/swap-3-bob --to bob-copy
```

If it says that no swap has begun there, this copy has only the keys. It will do too: `cp -Rp` it, to a name that is not there yet.

**If you have no copy at all,** the seed of your account still gets you what is on Zenon. Make a new directory with it, only for this: `ptlc-swap keygen --dir alice-copy --role alice --account-seed-file alice.seed`. With that, `reclaim` takes back what you have locked once it has expired, and `receive` takes in what you have been paid. Nothing else is to be had without a copy: Bob cannot answer Alice, and Alice cannot take bitcoin back.

**Do not ask `status` of a copy.** It knows only what had happened when the copy was made, and says `not funded` although your funds are locked.

**If you gave bitcoin,** no command here shows what you have locked. Your wallet does: `btc -rpcwallet=alice listtransactions`. Go on with [your own part](#you-are-alice-and-gave-bitcoin).

**If you gave tokens,** ask the chain: `ptlc-swap balance --dir bob-copy --rpc http://127.0.0.1:35997`. **If it names nothing that is locked, do not give up,** also if it shows tokens of yours: it adds up what you have of each, and that can be what you had besides. Unless you know for certain that you had not locked yet, the other has taken yours, as agreed, and theirs are still to come. That is the moment to be quick: go on below.

**Is it the right copy?** The commands below say first which agreement a copy is of, what you give and get in it, and from which account. Compare that with the swap that you have lost. If another swap had the same sums, ask the other for the number in their `alice.agreement` or `bob.agreement`. If it is the wrong copy, move it away, and make one of the right one under the same name.

#### You are Bob

**You may have only minutes.** Alice's side does not know that you are gone, and takes your tokens as agreed. You have to answer before her own lock expires.

1. **Take your lock for this copy's own.** The command finds it on the chain:

   ```sh
   ptlc-swap adopt --dir bob-copy --rpc http://127.0.0.1:35997
   ```

   If the copy is from right after `keygen`, it has only the keys. Then the command also needs what `accept` had, `--mailbox` or its replacement included, and Alice's `run` has to be going:

   ```sh
   ptlc-swap adopt --dir bob-copy --rpc http://127.0.0.1:35997 --peer alice.card --expect bob.limits --mailbox mail
   ```

   If these files are gone too, ask Alice for `alice.card`, and write `bob.limits` again as in [step 4](#4-write-down-what-you-agreed-on), or for bitcoin as in [its own step 4](#swaps-for-bitcoin).

   It says which agreement this is, and when you made the lock. **If that is another swap, this is the wrong copy:** move it away, and take the right one. If your account has locked again since, the command sees that by itself, and refuses.

   With a copy that has only the keys, the number can also differ in the right one: Alice has sent a second offer since, and `run` may be unable to answer her. Start it all the same: it takes yours back if she does not.

2. **Start `run` from the copy** with the options that you had, and keep it going. For bitcoin, that includes `--bitcoin-rpc` and `--bitcoin-cookie`, and `--bitcoin-wallet` if you had it:

   ```sh
   nohup ptlc-swap run --dir bob-copy --rpc http://127.0.0.1:35997 --mailbox mail >> bob.log 2>&1 &
   echo $! > bob.pid
   ```

   If it says that it waits for a message from Alice, ask her to keep her `run` going.
3. **At the end, look at your account** with `balance`, as above, and for bitcoin at your wallet: `btc -rpcwallet=bob getbalances`. `run` may name the end wrongly.

**Take the same steps if you had answered already** when you lost the directory. An answer that waits can still be lost, and a reorganization can take back one that was confirmed. Only `run` sends it again, and it takes in what you are paid. If nothing was wrong with your answer, `run` can go on until her lock expires, and then call a loss what is none: look at your account. If you have only the keys, ask Alice about her `run`. If it has only stopped, she has to start it again, and you go on with step 1. If it has ended with `done`, `adopt` cannot get her offer any more. Then use `receive`, as for [Alice](#you-are-alice-and-gave-tokens): it takes in the tokens that your answer was paid.

If `adopt` finds no lock, ask another node too, with `--rpc`: yours may be new, or behind. If that finds none either, you had not locked yet. A copy from after `accept` goes on with `run` then. With only the keys, use `reclaim` before you let the swap go, as [Alice does](#you-are-alice-and-gave-tokens): it shows whether the account has anything locked after all.

#### You are Alice, and gave tokens

You cannot finish the swap, and Bob cannot take yours unless you have shown `t`. After the expiry, take them back. Any copy will do, also one with only the keys:

```sh
ptlc-swap reclaim --dir alice-copy --rpc http://127.0.0.1:35997
```

- **It finds what you have locked,** and says how much that is. If the copy has only the keys and the account has locked more than once, it lists the entries, and you name one with `--entry`. Never name one that another swap still needs.
- **It waits** for the expiry, which can take hours, and then until the account has the tokens. If it is stopped, start it again, also much later: nothing is lost by that. To let it go on without this terminal, start it with `nohup` as you do with `run`.
- **It is done** when it says `the account has the tokens of the entry back`. `balance` shows them about a minute earlier.
- **If you had unlocked Bob's tokens already,** they are yours once a momentum has taken your Unlock, whatever becomes of your own, and he need not do anything for that. `receive` takes them in, as below. `reclaim` leaves them where they are.
- **If it says that this may be the wrong copy,** it is that of another swap. Nothing is gone: take the right one.
- **If the lock is gone while it waits,** Bob has taken it, after your Unlock. If a momentum took that in time, his tokens are yours, and `receive` takes them in, as below.
- **If it finds nothing at all,** and you had locked, look first at the account that it names. If you had locked from another one, this is the copy of another swap, and nothing is gone. If it is the right one, ask another node too, with `--rpc`. If that finds nothing either, Bob has taken it, after your Unlock. If a momentum took that in time, his tokens are on their way to your account:

  ```sh
  ptlc-swap receive --dir alice-copy --rpc http://127.0.0.1:35997
  ```

  It is done when it says `the account has all that the contract has paid it`. If it adds that nothing came in just now, look at `balance`. If that does not show his tokens either, ask another node.

#### You are Alice, and gave bitcoin

1. **Take in what is yours already.** If you had unlocked Bob's tokens, they are yours once a momentum has taken your Unlock, and the bitcoin is for him to take. You may not know how far your `run` had come, so do this first, and at once. If there is nothing, it does no harm:

   ```sh
   ptlc-swap receive --dir alice-copy --rpc http://127.0.0.1:35997
   ```

   If it receives Bob's tokens, you have what you were to get. If he never takes the bitcoin, it stays where it is, and after `L` step 2 gets it back for you too. He then has neither.

2. **If not, take the bitcoin back,** from `L` on. Your wallet knows the transaction that locked it:

   ```sh
   ptlc-swap refund --dir alice-copy --bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie $COOKIE --bitcoin-wallet alice
   ```

   If the copy has only the keys, the command also needs the agreement, which `offer` has printed:

   ```sh
   ptlc-swap refund --dir alice-copy --bitcoin-rpc http://127.0.0.1:18443 --bitcoin-cookie $COOKIE --bitcoin-wallet alice --terms alice.agreement
   ```

   If that file is gone too, ask Bob for his `bob.agreement`, which has the same in it. If he has lost the file and still has his directory, `ptlc-swap agreement --dir bob` prints it again. If he has none, since his `accept` never took your offer, you had locked nothing, and you are done: your `run` locks only once he has answered.

- **Too early,** the command says what it waits for, and ends. Try again some minutes after that time.
- **The refund goes to the address that you gave `keygen`.** Nothing is sent before the wallet that you name says that it has this address. If its wallet is lost, take a new address of a wallet that you have, and add it with `--to`. Look at it twice: what goes to a wrong address is gone.
- **Never start `run` again after a refund with `--to`.** It knows only the address from `keygen`, and can send the bitcoin there. In this directory it refuses, and `status` says so, but another copy does not know of the refund. If you lose the wallet while `run` goes on, stop `run` shortly before `L`, not sooner, and use `refund --to` then. If `run` has sent its own refund already, and no block has it yet, yours takes its place with a higher fee, such as `--fee-sat 3000`.
- **If your wallet is new or restored,** it does not know what the old one has paid. Let it scan the chain first, or name the transaction with `--funding`. If `refund` finds none, it prints a command with which your node finds it by itself, as `txid`. Bob's `status` shows it too, in the line `peer:`, once your side has told him of it.
- **A file from Bob** is taken only if all that it has of you is from your own keys. The refund then pays the fee of `--fee-sat`, or 1,000 sat. The files of your offer do as well: `--terms terms.json --peer bob.card`.
- **If the bitcoin is spent,** look first at the agreement that the command names. If it is not that of the swap that you have lost, this is the copy of another one, and says nothing about yours. With `terms.json` and Bob's card, go by the sums: these files do not have the number. If it is the right one, Bob has taken it, or an earlier refund of yours. If Bob has, his tokens are yours: go back to 1.
- **After it,** `status` still says that funds are at stake, since it asks no node. Look at your wallet, and do not start `run` again.

#### The directory turns up again

- **You have not used anything yet, or `reclaim` still waits, or it found nothing:** stop it, and start `run` from the directory, at once.
- **`adopt` has taken your lock:** go on with the copy, and never start `run` from the old one again.
- **`reclaim` has sent its Reclaim:** let it finish, and never start `run` again.

### `run` says that this is an older copy

It has found a lock that its journal does not know. If you have a newer directory, use that. If not, this is [a lost directory](#a-lost-directory).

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
| `NoM RPC transport: ...` or `Bitcoin RPC transport: ...` | Your node is away, or the tunnel to it. Bring it back, and leave `run` going: it goes on by itself. If that takes longer, start `run` again with the `--rpc` of another node. |
| `no proof of work for difficulty ...` | Nothing: it goes on searching. Fused QSR avoids it. |
| `further NoM node` ... `may be of no help now` | Look first whether your clock is right: if it is ahead, every node looks behind. If it is right, this node of `--also-rpc` is behind or cut off. If nothing is locked yet, stop `run` and start it again with another one there. The swap goes on without it as well, with one node fewer to rely on. |
| `no momentum has taken` ... `yet` | Your node has no pillar among its peers. Connect it to one, or stop `run` and start it again with the `--rpc` of another node. |
| the node's newest momentum is too old, or its last ones came too slowly | Look whether the node has peers and is synced, and whether your clock is right. |
| `the NoM node may not follow the chain: its last` ... `momentums took` ... | If it is the node of a pillar, it can be on a branch of its own. Stop `run` and start it again with the `--rpc` of another node. If the chain has only stood still, this passes within about two minutes. |
| the account cannot pay more | Fuse more QSR for it. |
| `could not reach the peer`, or the connection `ended without an answer` | Ask the other whether their `run` goes on, and look at your tunnel. |
| messages `wait until the peer connects to this address` | Ask the other whether their `run` goes on, and whether it has your address. |
| Bob may have missed the peer's Unlock | Stop `run` at once, and start it with the `--rpc` of another node. |

### The wallet has replaced the funding

After `L`, stop `run`, and use `refund` as [above](#you-are-alice-and-gave-bitcoin), with `--funding` and the id that `run` has named.

### A new version of the engine

Finish the swap with the old one if you can. If you cannot, stop `run`, replace the program, and start it again with the same command. Never go back to the older version after that.
