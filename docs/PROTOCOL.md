# The protocol between the parties

This document says what the two parties of a swap send each other, byte for byte, and what each of them publishes. It is enough to write a second implementation, or to check this one without reading its code. It describes what the engine speaks today: version 1 of the messages and of the v1b agreement, and version 2 of the v1a agreement.

It does not say how to get a block or a transaction confirmed in time, how to survive a crash, or what the protocol relies on. Those are the engine's work and are in `docs/SAFETY.md`. The protocol has had no independent review: do not use it with real funds.

`fixtures/peer_v1.json` has an example of everything below, with synthetic keys. `scripts/check_protocol.py` checks it without the engine. Its first version was written from this document alone, by an agent that had not seen the engine.

## Notation

- `||` joins bytes. Integers are unsigned and big-endian unless stated otherwise: `u8`, `u32`, `u64` and `u128` have 1, 4, 8 and 16 bytes. `i64` has 8 bytes in two's complement.
- `sha256` and `sha3` are SHA-256 and SHA3-256. `tagged(tag, m)` is `sha256(sha256(tag) || sha256(tag) || m)`, as in BIP340.
- `"text"` is the text's ASCII bytes, and `\0` a zero byte.
- `G` is the generator of secp256k1. An x-only key is the 32-byte x-coordinate of a point with an even y, as in BIP340.
- In JSON, bytes are lowercase hexadecimal, and token amounts are decimal strings without a sign or leading zeros. Other numbers are JSON integers without a fraction or an exponent. A u64 can be larger than what a reader keeps exactly that takes numbers as doubles. An object with an unknown field, a missing field, the same field twice or another spelling of a value is refused.
- Sums and differences are those of whole numbers. They do not wrap, and a time can come out negative: then it has passed.

## The swap

Alice knows a secret scalar `t`, from 1 to the group's order `n` less one, and publishes the point `T = t·G`. She makes a new one for each swap: after the first swap with it, Bob knows it, and could take her side of the next without giving his. There are two profiles:

| | v1a: NoM to NoM | v1b: NoM to Bitcoin |
| --- | --- | --- |
| Alice locks | the long leg, a NoM entry for Bob | the bitcoin, in a Taproot output |
| Bob locks | the short leg, a NoM entry for Alice | a NoM entry for Alice |
| Alice takes Bob's leg with | his pre-signature, completed with `t` | `t` itself |
| Bob then takes Alice's leg with | her pre-signature, completed with `t` | her pre-signature, completed with `t`, and his own signature |

A NoM entry is one of go-zenon's PTLC contract. Its creator locks an amount of a token in it, for one recipient. The recipient takes it before its expiry with an `Unlock` that carries a signature or a scalar. From the expiry on, the creator takes it back with a `Reclaim`. Times on NoM are those of the momentums, in Unix seconds, and for each call the momentum counts that confirms its send, however late the contract receives it.

## The agreement

Both parties hold the same agreement. Alice writes it. Each is an object with these fields in JSON, besides `"profile": "v1a"` or `"profile": "v1b"`:

| Field | Type | Meaning |
| --- | --- | --- |
| `version` | u8 | 2 in v1a, and 1 in v1b |
| `session` | 32 bytes | random, chosen by Alice for this swap |
| `chain_id` | u64 | the NoM chain identifier |
| `genesis` | 32 bytes | the hash of the NoM genesis momentum |
| `confirmations` | u64 | how many momentums confirm a NoM send; the one that holds it is the first |
| `alice`, `bob` | party | `identity`: an Ed25519 public key for the messages; `account`: the 20 bytes of a NoM address |
| `adaptor` | 33 bytes | `T`, compressed: `02` or `03` and the x-coordinate |

v1a goes on with:

| Field | Type | Meaning |
| --- | --- | --- |
| `long`, `short` | leg | `token`: the 10 bytes of a token standard; `amount`: u128; `lock_key`: an x-only key of whoever funds the leg, from which the entry's lock is made; `expiry`: i64 |
| `timing` | | `confirm`, `skew`, `alice_window`, `bob_window`: u64, in seconds, see below |

v1b goes on with:

| Field | Type | Meaning |
| --- | --- | --- |
| `nom` | leg | `token`, `amount` and `expiry` of Bob's entry, as above |
| `bitcoin` | leg | see below |
| `timing` | | `confirm`, `skew`, `alice_window`, `btc_confirm`, `btc_window`: u64, in seconds, see below |

The fields of `bitcoin`:

| Field | Type | Meaning |
| --- | --- | --- |
| `network` | | `"regtest"` or `"signet"` |
| `genesis` | 32 bytes | the hash of block 0, in the order in which Bitcoin Core prints it |
| `alice_key`, `bob_key` | 32 bytes | the x-only keys that sign in the scripts |
| `amount_sat` | u64 | the value of the locked output |
| `locktime` | u32 | from when Alice may take the bitcoin back, in Unix seconds, compared with the median time past |
| `bob_output_key`, `alice_output_key` | 32 bytes | the output keys of the Taproot addresses for Bob's claim and Alice's refund |
| `fee_sat` | u64 | the fee of the claim, and of the refund |
| `confirmations` | u32 | how many blocks confirm a Bitcoin transaction |

The times in `timing` are what the parties allow for:

- **`confirm`:** how long a NoM send may take to have its `confirmations`.
- **`skew`:** how far a party's clock and the times of the momentums may be apart.
- **`alice_window`:** how long before the expiry of Bob's entry Alice has to see it with its confirmations. She unlocks it in that time.
- **`bob_window`, or `btc_window` in v1b:** how much time Bob has, beyond one `confirm` after the expiry of his entry, to take Alice's leg.
- **`btc_confirm`:** how long the transaction with the locked output may take to have its `confirmations`.

### Its encoding and digest

The encoding of an agreement joins these fields in this order:

```text
v1a:  u8 version || u8 1 || session || u64 chain_id || genesis || u64 confirmations
      || alice.identity || alice.account || bob.identity || bob.account || adaptor
      || for long, then short:  token || u128 amount || lock_key || i64 expiry
      || u64 confirm || u64 skew || u64 alice_window || u64 bob_window

v1b:  u8 version || u8 2 || session || u64 chain_id || genesis || u64 confirmations
      || alice.identity || alice.account || bob.identity || bob.account || adaptor
      || nom.token || u128 nom.amount || i64 nom.expiry
      || u8 network || genesis || alice_key || bob_key || u64 amount_sat || u32 locktime
      || bob_output_key || alice_output_key || u64 fee_sat || u32 confirmations
      || u64 confirm || u64 skew || u64 alice_window || u64 btc_confirm || u64 btc_window
```

`network` is 1 for regtest and 2 for signet. All bytes are in the order in which JSON has them, also both `genesis`. The digest of the agreement is `sha256("Zenon/PTLC/swap/agreement/v1\0" || encoding)`. Every message names it.

### Its rules

A party refuses an agreement that breaks one of these:

- `version` is 1 or 2 in v1a, and 1 in v1b. `session` is not zero. `chain_id` and `genesis` are not zero. `confirmations` is from 1 to 1,000.
- Both accounts begin with a zero byte, have at least one other byte that is not zero, and differ. The identities are points of Ed25519, not of small order, and differ. Whether they are in the subgroup of prime order is not asked, and every key made from a seed is.
- `adaptor` and every x-only key, the two output keys of v1b included, are points of secp256k1. In v1a, the lock keys differ.
- A token and an amount are not zero. An expiry is from 1 to 2^40.
- No time in `timing` is more than 365 days. `confirm` is not zero, and `alice_window > confirm + skew`. In v1a, `bob_window > skew`. In v1b, `btc_window > skew`, and `btc_confirm` is not zero.
- v1a: `short.expiry + confirm + bob_window <= long.expiry`.
- v1b: `nom.expiry + confirm + btc_window <= refundable`. That is the earliest time at which Alice's refund can become valid: `locktime` on regtest, and `locktime - 7200` on signet, whose median time past may run two hours ahead.
- v1b: `alice_key` and `bob_key` differ. `amount_sat` is at most 21 million bitcoin. `fee_sat` is not zero, and `fee_sat + 330 <= amount_sat`. `locktime` is at least 500,000,000. The Bitcoin `genesis` is not zero. The Bitcoin `confirmations` are from 1 to 100.

An agreement for a new swap also has to keep these. A swap that is under way does not end over them:

- v1a: `version` is 2. In version 1, the lock of an entry was the `lock_key` itself, and nothing on the chain said which swap the entry was for. An engine carries such a swap to its end, and begins none.
- `confirm >= 10 * confirmations`, since a momentum comes about every ten seconds.
- v1b: neither output key is that of the locked output itself.

These rules keep an agreement from being nonsense. They do not make it good. One that leaves Bob eleven seconds from the expiry of his entry to have his claim in a block keeps all of them. So Bob has limits of his own, from before he sees any agreement: what he gives and gets, the fee, how long his funds can be locked, how many confirmations there have to be, and how much time he has to answer once his entry has expired.

Alice also writes what is Bob's own: `bob.identity`, `bob.account`, and `short.lock_key`, or `bob_key` and `bob_output_key`. She has these from him, and he checks that they are the ones that he has made for this swap. With another `bob_output_key`, his own claim would pay somebody else.

Both compare `chain_id`, `network` and both `genesis` with those of their own nodes. The rules cannot: an agreement for `regtest` leaves out the two hours of signet.

### Its times

A party compares these with its own clock. It also looks at the newest momentum of its node: past a deadline, it does not send either, and nobody can take an entry back before a momentum is from the expiry or later.

| Until or from | v1a | v1b |
| --- | --- | --- |
| Alice funds before | `short.expiry - 2 * confirm - alice_window` | `nom.expiry - btc_confirm - confirm - alice_window` |
| Bob funds before | `short.expiry - confirm - alice_window` | `nom.expiry - confirm - alice_window` |
| Alice shows `t` before | `short.expiry - confirm - skew` | `nom.expiry - confirm - skew` |
| Bob takes his entry back from | `short.expiry + skew` | `nom.expiry + skew` |
| Alice takes hers back from | `long.expiry + skew` | once the median time past is more than `locktime` |

The third is the one that protects Alice. The contract refuses an Unlock that a momentum takes at or after the expiry, but its data shows `t` all the same. Bob could take her leg with it, and keep his own.

## The NoM side

### The entry

The funder of a NoM leg sends `Create(int64 expiry, uint8 pointType, bytes pointLock, address destination)` to the PTLC contract, whose address has the bytes `01b3b6e5adcb4c15ff06318c6318c6318c6318c6`. The send carries the leg's token and amount. The call data are the first four bytes of `sha3("Create(int64,uint8,bytes,address)")`, and then the arguments as the Ethereum ABI packs them. An `address` here has 20 bytes, like one of Ethereum, and a `hash` is packed as `bytes32`. The entry's identifier is the hash of that send block.

| | expiry | `pointType` | `pointLock` | destination |
| --- | --- | --- | --- | --- |
| v1a, long | `long.expiry` | 1 | the lock of the long leg | Bob's account |
| v1a, short | `short.expiry` | 1 | the lock of the short leg | Alice's account |
| v1b | `nom.expiry` | 2 | `adaptor` | Alice's account |

In v1a, the lock says which swap the entry is for. It is the x-coordinate of

```text
P + h·G        h = sha256("Zenon/PTLC/swap/lock/v2\0" || digest || u8 leg || lock_key)
```

where `P` is the point of the leg's `lock_key` with an even y, `digest` that of the agreement, and `leg` 1 for the long leg and 2 for the short one. `h` is read as a big-endian number. If it is not below `n`, or if the sum is no point, the agreement is refused. The funder signs with the secret of that sum.

The other party reads the entry from its own node. It relies on it only if the entry has exactly these values, the leg's token and amount and the funder's account as its creator, and if the block that made it has the agreement's `confirmations`. An entry can also have a second lock, for its creator, which `embedded.ptlc.getById` does not show. It works from the expiry on only, so the recipient need not care.

An entry that is not there yet, or that has too few confirmations, is no failure. The node of one party can be behind that of the other. So the party looks again until its time is over.

### The Unlock

The recipient sends `Unlock(hash id, bytes signature)` to the contract with no amount, from the account that the entry names. The call data are the first four bytes of `sha3("Unlock(hash,bytes)")`, and then the arguments, packed in the same way.

For an entry of type 2, `signature` is the 32-byte scalar whose point is the lock: `t`. The contract refuses one that is not below `n`. For one of type 1, it is a BIP340 signature with the key that is the lock, over this message:

```text
sha3("zenon-ptlc-unlock:v1" || u64 chain_id || contract || u8 1 || id || destination)
```

`u8 1` is the `pointType`, `contract` the 20 bytes above and `destination` the recipient's account. go-zenon has both in [`vm/embedded/definition/ptlc.go`](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/vm/embedded/definition/ptlc.go).

The creator takes the entry back with `Reclaim(hash id)`, also with no amount.

Anyone may also send `ProxyUnlock(hash id, address destination, bytes signature)`. It pays `destination`, and the contract refuses any but the entry's own. What is signed is the same. Whoever waits for an Unlock has to read both.

### Pre-signatures

A pre-signature is 65 bytes, as the [Zenon PTLC adaptor profile v1](https://github.com/edgepillar/zenon-ptlc-spec/blob/b877a1956485f4196b172e3c62a065e3c7ee9d2e/SPEC.md) defines it: a compressed point `N` and a scalar `s'` that is not zero and below `n`. Let `R` be the point of `N`'s x-coordinate with an even y, and `epsilon` be 1 if `N` itself has an even y and -1 otherwise. For the key `P`, the message `m` and `T`, it is valid if

```text
s'·G = R - epsilon·T + e·P        e = tagged("BIP0340/challenge", x(R) || x(P) || m) mod n
```

Whoever knows `t` makes it the BIP340 signature `x(R) || (s' + epsilon·t mod n)`. Whoever has both computes `t = epsilon·(s - s') mod n`. So the signature that takes one leg shows what completes the other.

The other party cannot tell how the signer has picked its nonce, but the signer's key hangs on it. It has to come from the key, `T` and the message, as the profile above has it.

### One entry, one swap

What is signed for an entry does not name the agreement. The lock does, and so an entry of v1a counts in one swap only. In v1b the same comes from `T`, to which the entry is locked, and from the keys in the locked output. For that, each party makes new keys for every swap, `identity` included, and never begins one twice. An account can be in several swaps at once.

## The Bitcoin side

### The locked output

The output pays `amount_sat` to a Taproot key with two scripts. Its internal key is the point of BIP341 that has no known secret, `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`. Both leaves have version `c0`:

```text
claim:   <alice_key> OP_CHECKSIGVERIFY <bob_key> OP_CHECKSIG
refund:  <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <alice_key> OP_CHECKSIG
```

Keys are pushed with their 32 bytes, and the locktime as the shortest script number. Alice makes the transaction that has this output. It has at most 30,000 bytes with its witness, and is not a coinbase. If several of its outputs have this script and value, only the first counts, and `vout` names that one.

### The claim

The claim has version 2, no locktime and one input: the locked output, with sequence `ffffffff`. It has one output, which pays `amount_sat - fee_sat` to `bob_output_key`: the script `51 20 bob_output_key`. Both parties sign its digest for the claim leaf, as BIP341 and BIP342 define it: with the default hash type, one input and no annex.

Alice sends her pre-signature over that digest, with `alice_key` and `T`. Once Bob has `t`, he completes it. His claim has the witness

```text
<Bob's signature> <Alice's signature> <claim script> <control block>
```

### The refund

Alice takes the output back with a transaction of the same form that pays `amount_sat - fee_sat` to `alice_output_key`. Its locktime is `locktime` and the sequence of its input `fffffffe`. She signs it for the refund leaf, and its witness is

```text
<Alice's signature> <refund script> <control block>
```

A block can have it once the median time past is more than `locktime`.

## The messages

A message has a kind and a body. In JSON, the body is an object with `kind` and the fields below. Its encoding is the kind's number as one byte, and then the fields in the order of this table. In JSON, the order of the fields does not matter.

| No. | `kind` | From | Fields | Encoding of the fields |
| --- | --- | --- | --- | --- |
| 1 | `offer` | Alice | `agreement`, with its `profile` | the agreement's encoding |
| 2 | `accept` | Bob | | |
| 3 | `long_funded` | Alice, v1a | `entry_id`, `pre_signature` | 32 bytes, 65 bytes |
| 4 | `short_funded` | Bob, v1a | `entry_id`, `pre_signature` | 32 bytes, 65 bytes |
| 5 | `abort` | both | `reason` | u8 |
| 6 | `btc_funded` | Alice, v1b | `funding`, `template`, `vout`, `pre_signature` | u32 length and `funding`, u32 length and `template`, u32 `vout`, 65 bytes |
| 7 | `nom_funded` | Bob, v1b | `entry_id` | 32 bytes |

In `btc_funded`, `funding` is the whole signed transaction and `template` the claim without its witness, both as Bitcoin serializes them. `vout` is the index of the locked output in `funding`.

The reasons of an `abort` are `declined` (1), `timing` (2), `invalid_entry` (3), `invalid_pre_signature` (4) and `conflict` (5). They are for whoever reads them, and the receiver treats all alike: if it has sent nothing yet that locks its funds, it is done, and otherwise it goes by what is on the chains. The engine calls any fault of a `btc_funded` an `invalid_pre_signature`.

### The envelope

Each message travels in an envelope, a JSON object of at most 65,536 bytes:

| Field | Type | Meaning |
| --- | --- | --- |
| `version` | u8 | 1 |
| `session` | 32 bytes | the agreement's `session` |
| `agreement` | 32 bytes | the agreement's digest |
| `sequence` | u64 | counts the sender's messages in this swap, from 0 |
| `sender` | 32 bytes | the sender's `identity` |
| `body` | object | the message |
| `signature` | 64 bytes | Ed25519, with `sender`, over the bytes below |

```text
"Zenon/PTLC/swap/envelope/v1\0" || u8 version || session || agreement || u64 sequence || sender || body's encoding
```

The receiver takes an envelope only if the version is 1, session and digest are those of its agreement, the sender is the other party, the signature is valid, and the table of the messages gives this one to that sender in this profile. An `offer` also has to carry the same agreement. Everything else is dropped without an answer, and so is an `offer` that Bob does not want.

Verification of the signature is strict. It refuses a key or a nonce point `R` of small order and a scalar `s` that is not below the group's order, and holds `s·B = R + k·A` of RFC 8032 without the cofactor.

A Bob who has no agreement yet takes it from the `offer`. He checks its rules, and then the envelope against it. Before he accepts, he has to compare it with his own limits, with his own keys and accounts, and with those that he expects of Alice. How the parties learn each other's keys is not part of this protocol.

### Delivery

Messages can be lost, come twice or come late. A party sends all of its messages again from time to time until its swap has ended: the engine does so each minute. A message that is sent again is the same, with the same sequence number. A receiver ignores one that it has already, and keeps the first of a kind if a later one differs. It needs the sequence number for nothing.

Two transports are in use:
- **TCP.** One party listens, and the other calls it. Both may listen and call: then each does both, and a message can come twice.
  1. The caller connects, writes its envelopes, each as one line of JSON ended by `\n`, then a call as the last line, and leaves the connection open.
  2. The other one writes the envelopes that it has for the caller in the same way, then the line `{"answered":1}`, and closes the connection.
  3. Only now does the caller know that its own envelopes have been read. It calls again, so that the other one always has a call to answer.

  Either side reads at most 16 lines of a connection, so at most 15 envelopes go with a call or an answer, and the rest with the next one. An answer without its last line counts for nothing. The one that listens answers only once it has kept every envelope of the call.
- **A directory.** An envelope is a file in `to-alice` or `to-bob`, named after the first 8 bytes of the session and the sequence number in decimal, with zeros up to eight digits: `0001020304050607-00000003.json`.

A call is a JSON object:

| Field | Type | Meaning |
| --- | --- | --- |
| `version` | u8 | 1 |
| `caller` | 32 bytes | the caller's `identity` |
| `took` | list of u64 | the sequence numbers of the envelopes that came with earlier answers |
| `signature` | 64 bytes | Ed25519, with `caller`, over the bytes below |

```text
"Zenon/PTLC/swap/call/v1\0" || u8 version || caller || the other party's identity || u64 count of took || each of them as u64
```

What the caller took needs no other answer, unless it is sent again. It leaves a number out once a call that had it was answered. A call that is not from the other party, or has no valid signature, gets no answer. The signature is verified as strictly as that of an envelope.

## Who does what, and when

In v1a:

1. **Alice** sends `offer`. **Bob** checks it and sends `accept`.
2. **Alice** waits for the `accept`, and then makes the long entry, if it is still time. Once it has its confirmations, she sends `long_funded`: its identifier, and her pre-signature with the key of its lock over Bob's Unlock message for it.
3. **Bob** checks the pre-signature and the entry. He then makes the short entry, if it is still time. Once it has its confirmations, he sends `short_funded`: its identifier, and his pre-signature with the key of its lock over Alice's Unlock message for it.
4. **Alice** checks both in the same way. If it is still time, she completes the pre-signature and sends her Unlock. This shows `t`.
5. **Bob** reads her Unlock, also if no momentum has it yet, computes `t` and checks `t·G = T`. He passes over every call for his entry that does not give `t`, since anyone can send one, and goes on looking. He completes her pre-signature. He sends his Unlock, which has to be confirmed before `long.expiry`.

In v1b:

1. The same.
2. **Alice** waits for the `accept`, and then makes the locked output, if it is still time. Once it has its confirmations, she sends `btc_funded`.
3. **Bob** checks that the transaction has the output, that the claim is the one above to the byte, the pre-signature, and that the output is unspent and has its confirmations. He then makes the NoM entry, if it is still time. Once it has its confirmations, he sends `nom_funded`.
4. **Alice** checks the entry. If it is still time, she sends her Unlock with `t`.
5. **Bob** reads `t` from her Unlock and checks `t·G = T`, as in v1a. He completes her signature, adds his own and broadcasts the claim. A block has to have it before Alice's refund can become valid.

Each party stops where a check fails or the time is over. One that has sent nothing yet that locks its funds sends an `abort` and is done. One that has takes it back when it may. An `abort` binds nobody: funds that are locked move only by what is on the chains.

In v1b, Alice needs no message to take Bob's entry, since all that she needs is on the chain. So Bob has to look for her Unlock from the moment he makes the entry.

## The examples

`fixtures/peer_v1.json` holds:

- **`swaps`:** one swap of each profile.
  - `agreement`, its `encoding` and `digest`, and the `times` of the table above, from `alice_funds_before` to `alice_takes_back_from`. The last one is missing in v1b, where the chain decides it.
  - `t`, which only Alice would know. The two swaps share it and the identities, which two real swaps must never do.
  - `entries`: for each NoM entry its `leg`, its `id`, in v1a its `lock`, the call data of its `create` and `unlock`, and for one of type 1 the `message` and the `signature` of the Unlock. The identifiers are made up, since they would be the hashes of blocks.
  - `bitcoin`, in v1b: `claim_script` and `refund_script`, the locked output's script as `output_script`, the identifier of the funding transaction as Bitcoin Core prints it, `funding_txid`, the digest that both sign for the claim, `claim_digest`, Alice's completed signature over it, `alice_signature`, and the signed `claim` and `refund`.
  - `messages`: who sends each (`from`), the `encoding` of its body, and its `envelope`. Every reason of an `abort` is there, so there are more than in any one swap.
- **`accepted_agreements`:** changes to the agreement of a profile that keep every rule for a swap that is under way, at the edge of one. `changes` has each new value by its field, such as `long.expiry`. With `new_only`, a new swap does not take it.
- **`refused_agreements`:** the same for changes that break a rule, and `why`. A value of `null` takes the field away. With `new_only`, only a new swap refuses it.
- **`refused_envelopes`:** envelopes that a party of the v1a swap does not take as one `from` the other, and `why`.
- **`calls`:** calls `from` a party of the v1a swap to the other.
