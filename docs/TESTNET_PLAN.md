# Test network readiness plan

The engine runs on a local go-zenon devnet and Bitcoin Core regtest with synthetic keys. This plan lists what a public test network needs: Bitcoin signet or testnet4, and a Zenon test network. For each item it records:
- the current state;
- a selected design, where there is one;
- how a test would show the design holds.

Decisions that are still open are marked **Unresolved**.

Nothing here authorizes running on a public network. Enabling one is item 1, and it waits for the owner's decision.

## 1. Network enablement

**State.**
- `BitcoinNetwork` has one variant, `regtest`. The runtime checks the chain name and genesis that `bitcoind` reports.
- The NoM side refuses chain identifier 1 (mainnet) and any genesis other than the agreement's.

**Design.** Add `signet` and `testnet4` variants, with their address encoding and chain names. Keep mainnet refused on both chains.

**Unresolved.**
- Whether and when the engine may run on a public test network. Such a run broadcasts transactions that others can see.
- Which Zenon test network, chain identifier and genesis to accept.

## 2. Finality and reorganizations

**State.**
- **NoM.**
  - A party relies on its own sends once they have the agreement's `confirmations` momentums.
  - It relies on the peer's entry once the peer's Create has them.
  - The contract's verdict on a Reclaim is read from the momentum store.
  - An entry that disappears from `getById`, which reads the account pool, is taken as final.
- **Bitcoin.**
  - Bob waits for `bitcoin.confirmations` blocks on Alice's funding before he funds.
  - The claim and the refund count as settled at one confirmation.
  - The session latches `output_spent` the first time a block spends the funding output, and never clears it.

**Problem.** A reorganization that removes the spending block leaves the session's view stale. Suppose it removes Bob's claim and the claim does not return to the mempool. Then Bob's session reads the output as spent by Alice's refund, and stops publishing the claim. From `L` on, Alice can then refund an output whose NoM leg she has already unlocked.

**Design.**
1. **Bob knows his claim's txid.** Alice's pre-signature covers the whole claim template, and a txid excludes the witness. So the claim's txid is fixed by the agreement and the funding outpoint.
2. **Every other spend is Alice's refund.** The refund leaf takes any transaction Alice signs, so its txid is not known in advance. Bob finds it by reading the blocks from the funding height to the tip. A swap spans few blocks, so this is bounded.
3. **A spend counts once it is deep.** A spend counts as settled only once it has `bitcoin.confirmations` blocks. Until then, each party keeps publishing its own spend and keeps watching both.
4. **Replace the latch.** `output_spent` becomes "settled at the required depth", and stays undecided while the deepest spend is shallower.
5. **The same rule for NoM.** NoM entries and sends follow the same rule with the agreement's `confirmations`.

**Tests.** Regtest scenarios that use `invalidateblock` and `reconsiderblock`:
- a claim removed by a one-block reorganization is published again and confirmed;
- a refund removed the same way does not hide a later claim;
- a reorganization deeper than `bitcoin.confirmations` is reported, not silently accepted.

## 3. Fees

**State.**
- Bob bounds the agreement's fee (`fee_sat_at_least`, `fee_sat_at_most`).
- Bob bumps a claim that waits in the mempool with a child that spends his own output. The package feerate doubles at each step, up to a cap (`runtime::bump`).
- Alice's refund keeps its fixed fee.

**Design.**
- Bump the refund the same way, through Alice's own output. A slow refund costs Alice time, not funds.
- On a public network, take the first-step feerate from `estimatesmartfee`, with the configured value as a floor.

**Tests.**
- A regtest refund deprioritized by `prioritisetransaction` is lifted by a child.
- An estimate below the floor is not used.

## 4. Funding message size

**State.** `BtcFunded` carries Alice's whole funding transaction. The transaction must fit in 4,096 bytes, because a peer message is at most 16 KiB. A wallet that spends many small outputs can exceed this.

**Design.**
- `BtcFunded` carries the funding txid and output index instead of the transaction.
- Bob's runtime reads the output's amount and script from his own node, which already runs with `-txindex`, and reports them to the session.
- The session checks them against the agreement before it relies on the output.
- This changes the v1b message format.

**Tests.**
- A funding transaction of more than 16 KiB settles a regtest swap.
- An outpoint whose amount or script differs from the agreement is refused.

## 5. Keys

**State.** Keystores are plain files with mode 0600.

**Design.** Encrypt the keystore at rest with a key derived from a passphrase.

**Unresolved.** The key-derivation function and its crate, which need a license and maintenance review.

## 6. Remote nodes

**State.** The HTTP client speaks plain HTTP/1.1. The engine is meant for nodes on the same host.

**Design.** A TLS client for remote NoM and Bitcoin nodes, with the server certificate pinned in the configuration.

**Unresolved.** The TLS crate and its dependency review.

## 7. Peer transport

**State.** The TCP transport accepts anyone who reaches its port. Each message is signed and bound to the session. A flood of connections can delay peer messages, but not chain actions.

**Design.** Limit connections per remote address, and close a connection whose first message fails verification.

## Order

The selected order is 2, 4, 7, 6, 5, then 1. Items 2 and 4 change what the parties rely on. Items 7, 6 and 5 change the exposure of a running party. Item 1 is a decision for the owner, not a code change.
