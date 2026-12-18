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
  - An entry that disappears from `getById`, which reads the account pool, counts as gone only once the receive that removed it has `confirmations` momentums. The contract's blocks are confirmed in height order, so the runtime waits for the block at the contract's frontier height when it first saw the entry missing.
- **Bitcoin** (#79).
  - Bob waits for `bitcoin.confirmations` blocks on Alice's funding before he funds.
  - A spend of the funding output counts only once it is `bitcoin.confirmations` blocks deep. Until then each party follows the node through a reorganization and keeps its own claim or refund going.
  - The runtime names the spend and its depth from one view of the chain. It finds the spender in the newest `bitcoin.confirmations` blocks, and reads the tip before and after. Bob needs no txid for Alice's refund, which her refund leaf lets her sign in any form.
  - The v1b model replays one-block reorganizations that move a spend higher or drop it, with one to three required confirmations. A live test invalidates the block that holds Bob's claim.

**Remaining.**
- **Deep reorganizations.** A Bitcoin transaction whose block, the one that held it `bitcoin.confirmations` deep, no longer holds it is reported. The runtime then holds every new send that commits funds or reveals `t`; claims, refunds and Reclaims go on. A live test shows Alice keeping `t` after her funding block is taken away.
  - The momentum that confirmed an entry's Create is watched the same way on NoM. What the runtime noted, and a reorganization once seen, survive a restart in `chain-watch-v1.json`.
  - Still open: a session that has settled no longer watches.

**Tests.**
- A NoM model scenario in which a removed entry comes back.
- Done: a regtest scenario that invalidates a block two or more deep (`alice_holds_her_unlock_after_a_deep_reorganization`).

## 3. Fees

**State.**
- Bob bounds the agreement's fee (`fee_sat_at_least`, `fee_sat_at_most`).
- Each party bumps its own claim or refund while it waits in the mempool, with a child that spends the party's own output (#75, #82). The package feerate doubles at each step, up to a cap (`runtime::bump`).
- The first step starts from the node's `estimatesmartfee` when that is higher than the configured feerate (#84).
- Live tests deprioritize a claim and a refund with `prioritisetransaction`, and the parties' children get each mined.

**Remaining.** On a public network, check how quickly the estimate reacts to a fee spike within the time Bob has before `L`.

## 4. Funding message size

**State** (#78). A funding transaction may have up to 30,000 bytes, about two hundred inputs. The peer envelope and the journal record are 64 KiB each, and `BtcFunded` carries the transaction in hexadecimal. Alice's runtime refuses a larger transaction before it journals or broadcasts it.

**Design, if larger transactions are needed.**
- `BtcFunded` would carry the funding txid and output index instead of the transaction.
- Bob's runtime would read the output's amount and script from his own node, which already runs with `-txindex`. The session would check them against the agreement before relying on the output.
- This changes the v1b message format.

## 5. Keys

**State.** Keystores are files with mode 0600. With `--passphrase-file`, the keystore is sealed at rest.
- **Key derivation.** Argon2id at the second recommended costs of RFC 9106 derives the key.
- **Encryption.** XChaCha20-Poly1305 encrypts the keystore under a random nonce.
- **Crates.** They come from RustCrypto: `argon2` 0.6.0 and `chacha20poly1305` 0.11.0, both under MIT or Apache-2.0. Their nineteen added dependencies are under the same terms, and no existing version changed.

**Remaining.**
- Hardware or wallet custody.
- Keeping keys out of a running process's memory.

## 6. Remote nodes

**State.** The HTTP client speaks plain HTTP/1.1. The engine is meant for nodes on the same host.

**Design.** A TLS client for remote NoM and Bitcoin nodes, with the server certificate pinned in the configuration.

**Unresolved.** The TLS crate and its dependency review.

## 7. Peer transport

**State.** The TCP transport accepts anyone who reaches its port. Each message is signed and bound to the session. A flood of connections can delay peer messages, but not chain actions.

**Loss.** A connection that the read budget cuts short loses its message, while the sender believes it was delivered. Every journaled message now goes out again each minute until the session ends (#80), so the message arrives later.

**Budget per address** (#85). The connections from one address share one read budget per round; further ones are read only briefly. Idle connections from one address therefore cannot keep a delivery waiting for more than a round.

**Allow list.** With `--accept-from`, connections from addresses outside the list are closed unread, at the cost of a fixed peer address. Without it, a flood from many addresses can still delay peer messages.

## Order

Items 2, 3, 4, 5 and 7 are done, apart from the remaining parts each item lists. Two items are decisions for the owner:
1. item 6, which lifts the engine's local-only boundary and needs a TLS crate and its review;
2. item 1, enabling a public network.
