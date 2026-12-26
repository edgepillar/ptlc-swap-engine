# A first swap on public signet

**This has not been done, and nothing here authorizes it.** A run broadcasts transactions that anybody can see and that nobody can take back. It is item 1 of `docs/TESTNET_PLAN.md`, and it waits for the owner's decision. This page is the procedure for that day.

Only the Bitcoin leg is on a public network. No public Zenon test network had the PTLC contract on 2026-12-22, so the NoM leg stays on a devnet of its own. Signet coins have no value. Use no key, account, wallet or machine that has anything to do with real funds.

The three runs below were rehearsed on 2026-12-26 with these commands, on a signet of its own with no link to any other node: two Bitcoin Core 32.1 nodes that were each other's only peer, a go-zenon devnet, a block every five seconds and shorter times. All three ended as this page says. The bump was not needed, and a miner with a clock two hours ahead opened the refund early. So the commands are right, and nothing is known yet about real blocks, fees and waits.

## What it needs

- **Two Bitcoin Core nodes on signet,** 28.0 or later, one for each party: `bitcoind -signet -txindex=1`, fully synced, each with a wallet of its own. `getindexinfo` has to say that `txindex` is synced. One node with two wallets works too, but then it does not show how a transaction gets from one party to the other.
- **Coins from a signet faucet** in Alice's wallet, at a segwit address: the amount, the fees and some more for a bump. A faucet sees the address and where the request comes from. So do the peers of a node, which can use `-proxy` and `-onlynet=onion`.
- **The devnet** of `docs/DEVNET_SWAP.md`, or a remote one behind TLS with a pinned certificate.
- **A build** of a commit whose long devnet run is green, with `--features tls` for a remote node.
- **Time.** With the defaults below, Bob's entry expires about two and a quarter hours after the start, and `L` is a little less than six and a half hours after it. The median time past runs about an hour behind the clock, so a refund opens after some seven hours. Both processes and all nodes have to run that long.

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
