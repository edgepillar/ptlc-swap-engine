# A first swap on public signet

**Done once, on 2026-12-26 and 27, with the owner's approval.** The results are at the end of this page. Nothing here authorizes another run: it broadcasts transactions that anybody can see and that nobody can take back, so each one is the owner's decision (`docs/TESTNET_PLAN.md`, item 1).

Only the Bitcoin leg is on a public network. No public Zenon test network had the PTLC contract on 2026-12-22, so the NoM leg stays on a devnet of its own. Signet coins have no value. Use no key, account, wallet or machine that has anything to do with real funds.

Before the runs, all three were rehearsed with these commands on a signet of its own with no link to any other node: two Bitcoin Core 32.1 nodes that were each other's only peer, a go-zenon devnet, a block every five seconds and shorter times. The bump was not needed there, and a miner with a clock two hours ahead opened the refund early.

## What it needs

- **Two Bitcoin Core nodes on signet,** 28.0 or later, one for each party: `bitcoind -signet -txindex=1`, fully synced, each with a wallet of its own. `getindexinfo` has to say that `txindex` is synced. A node that has just synced has no fee estimate yet, and then Alice's wallet cannot build her funding ("Fee estimation failed"). Start hers with `-fallbackfee=0.00002`, or wait until `estimatesmartfee 6` gives a rate. One node with two wallets works too, but then it does not show how a transaction gets from one party to the other.
- **Coins from a signet faucet** in Alice's wallet, at a segwit address: the amount, the fees and some more for a bump. A faucet sees the address and where the request comes from. So do the peers of a node, which can use `-proxy` and `-onlynet=onion`.
- **The devnet** of `docs/DEVNET_SWAP.md`, or a remote one behind TLS with a pinned certificate.
- **A build** of a commit whose long devnet run is green, with `--features tls` for a remote node.
- **Time.** With the defaults below, Bob's entry expires about two and a quarter hours after the start, and `L` is a little less than six and a half hours after it. The median time past runs about an hour behind the clock, so a refund opens after seven to eight hours, and then it waits for two blocks. Both processes and all nodes have to run that long.

## The terms

Both parties choose the same numbers. Alice first asks her wallet for an address of her own (`getnewaddress "" bech32m`), and Bob does the same. Each gives it to `keygen` as `--bitcoin-address tb1p...`.

```sh
ptlc-swap terms  --give "0.0002 BTC" --get "25 QSR" --rpc URL --confirmations 6 \
                 --bitcoin-rpc http://127.0.0.1:38332 --bitcoin-cookie DATADIR/signet/.cookie > terms.json
ptlc-swap limits --give "25 QSR" --get "0.0002 BTC" --confirmations 6 \
                 --bitcoin-network signet > bob.limits
```

- `limits` prints `answer_at_least`, which has to be about two hours. If it is a minute or two, it was not made for signet.
- `--fee-sat` is what the claim or refund pays, 1,000 by default. Ask `estimatesmartfee` first. A bump makes up for a fee that is too low.

`offer`, `accept` and `run` follow as in `docs/DEVNET_SWAP.md`. Give both sides `--bitcoin-wallet` and `--bump-feerate`, so that either can bump, and `--also-rpc` with a second NoM node.

## The runs

Do them in this order, each with fresh session directories. Stop if one ends in a way that this page does not say.

1. **Settle.** Both parties run until they finish. Each `run` ends without an error, and `status` says that both legs are redeemed.
2. **Settle with a bump.** The same with `--fee-sat 170`, which hardly pays for the relay, and `--bump-after 600`. Bob's `run` says that it bumped the claim. If blocks have room, they take the claim as it is, and there is nothing to bump. Note that instead.
3. **Refund.** Bob never funds. His `accept` only starts his session, and his `run` is what sends the Accept. So start it, and stop it as soon as it says `sent Accept`, for example with `--for 5`. If it runs any longer, he may fund. If it does not run at all, Alice never locks her bitcoin, and the run shows nothing: she sends an Abort at her deadline and ends. After the Accept, her `run` takes her bitcoin back once the median time past exceeds `L`.

After each run, `ptlc-swap recheck`, with the same nodes as `run`, compares the journal with both chains.

If something goes wrong with bitcoin locked, keep the session directory. `ptlc-swap refund` takes the bitcoin back by hand from `L` on (`docs/DEVNET_SWAP.md`).

## What to write down

For each run, in a new section of this page:

- the commit of the engine, and the releases of Bitcoin Core and go-zenon;
- the txids of the funding, of the claim or refund, and of each child, and the heights of their blocks;
- how long each of them waited for its block, and what it paid;
- `L`, the median time past when the refund opened, and the clock then;
- each note of `run` that was not expected, and what `recheck` printed.

Leave out host names, addresses of machines, local paths, and logs of the nodes. A txid links the runs to each other and to the faucet's payment, for good.

What this can show is that the engine works with real blocks, fees and relay on signet. It says little about a peer who cheats, and nothing about a chain whose blocks have value.

## Results of 2026-12-26 and 27

The engine was [9bea767](https://github.com/edgepillar/ptlc-swap-engine/commit/9bea7675408e8e268cb6f1d011fddc413e207fba), built without `tls`. Each party had a Bitcoin Core 32.1 node of its own on public signet, with no link to the other's. The NoM leg ran on a local devnet of go-zenon [9a41226](https://github.com/zenon-network/go-zenon/commit/9a4122627f26b685496977dab3bfca93a42bd9ce). Each swap was 0.00005 BTC for 25 QSR, with `--confirmations 6` and `--bump-feerate 5`. All times are UTC.

**1. Settle: as this page says.** From 21:25 to 22:23, 58 minutes. `L` was 03:47:31.

- Funding `98e1c1eb994b6db9444ea31767f11945dc34e4070d5fff21b358b65718d19801`: 310 sat for 154 vB, in block 336893 after 11 minutes.
- Claim `2ca2cd769c328fa20e268b92b3dbc3ff568cf9925b654fb0c5f99a9fd960bfda`: 1,000 sat for 161 vB, in block 336895 after 23 minutes.

**2. Settle with a bump: as this page says.** From 22:23 to 23:35, 72 minutes. `L` was 04:45:26.

- Funding `bb1271895cd97807750203a13d2a0666f87efc101e8547653699fe65880b60f7`: 310 sat for 154 vB, in block 336897 after 9 minutes.
- Claim `028947687257431b7680e4544f81c4b34936ac8feeb14dbfc7183f483557716a`: 170 sat for 161 vB, in block 336899 after 28 minutes.
- Its child `53023e0f8540bb4ab3562fbd0c89993873b59ecae485385ecf38209522c39883`: 1,190 sat for 111 vB, in the same block. Bob's `run` sent it exactly ten minutes after the claim, and the two together paid 5 sat/vB.

**3. Refund: as this page says.** From 23:36 to 08:05, eight and a half hours. `L` was 05:57:53.

- Funding `17b0b1cfd4468e1f745114d3579915df5378ce7e7d10b5b639b2c4d21c48b9cf`: 155 sat for 154 vB, in block 336901 after 29 minutes.
- Block 336946 came at 07:10:31 and took the median time past to 05:59:24, the first beyond `L`. Alice's `run` prepared her refund 23 seconds later, 73 minutes after `L` by the clock.
- Refund `a86e949b9ddd9b72b954099dd4859e770bdd8bd025ff967e720e651c7e01958b`: 1,000 sat for 138 vB, in block 336947 after 30 minutes.

No `run` said anything unexpected, and `recheck` found all noted blocks and momentums still in the chains. In the third run only Alice had something to recheck. Read raw from Bob's node, both claims and the refund spend the funding to the address in the agreement and pay the agreed fee.

What else they showed:

- **Blocks and waits.** The 59 blocks around these runs were 11.5 minutes apart on average and 30 at most. The median time past was 15 to 102 minutes behind the time of its block, 55 on average.
- **A reorganization.** At 02:26 both nodes took a block at height 336920, and at 02:52 both replaced it with another. It had been the tip for 26 minutes. The funding of the third run was 19 blocks below by then, so there was nothing to do, and Alice's `run` did nothing. A party that relied on one confirmation could have relied on that block.
- **Fees.** Blocks were 6 % full on average and 16 % at most, and `estimatesmartfee` gave 0.1 sat/vB. So the claim of 170 sat would most likely have got into the same block without its child. The second run shows that a bump comes in time and gets to the miner, not that it was needed.

What they did not show: a full block, a rise of the fees, a reorganization of a block with a transaction of the swap, or a peer who cheats. For those there are only the simulated world and the live tests.
