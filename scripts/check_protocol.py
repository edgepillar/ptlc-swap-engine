"""Checks fixtures/peer_v1.json against docs/PROTOCOL.md.

Its first version was written from docs/PROTOCOL.md alone, without a look at the engine, and it
shares no code with that. It computes
every value of the fixture again, verifies every signature, and refuses what the document
says is refused. The arithmetic is slow and not constant in time: it is for public test
values, never for a real key.
"""

import copy
import hashlib
import io
import json
import pathlib
import re
import sys

FIXTURE = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "peer_v1.json"
checks = 0


class Refused(Exception):
    """The document refuses a value. The text names the rule."""


def check(what, found, expected=True):
    global checks
    checks += 1
    if found != expected:
        sys.exit(f"MISMATCH in {what}\n  found:    {found}\n  expected: {expected}")


def check_fields(what, found, expected):
    check(f"the fields of {what}", sorted(found), sorted(expected))
    for name, value in expected.items():
        check(f"{what}: {name}", found[name], value.hex() if type(value) is bytes else value)


def sha256(data):
    return hashlib.sha256(data).digest()


def tagged(tag, data):
    return sha256(sha256(tag.encode()) * 2 + data)


# secp256k1, BIP340 and the adaptor signatures. A point is (x, y), and None is infinity.

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0] and a[1] != b[1]:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def multiply(k, point, plus=add, zero=None):
    total = zero
    while k:
        if k & 1:
            total = plus(total, point)
        point = plus(point, point)
        k >>= 1
    return total


def scalar(data):
    return int.from_bytes(data, "big")


def decompress(data):
    """The point of 33 bytes, or None. That of an x-only key is the one after a `02`."""
    x = scalar(data[1:])
    y = pow(x**3 + 7, (P + 1) // 4, P)
    if data[0] not in (2, 3) or x >= P or (y * y - x**3 - 7) % P:
        return None
    return x, y if y % 2 == data[0] % 2 else P - y


def compress(point):
    return bytes([2 + point[1] % 2]) + point[0].to_bytes(32, "big")


def signed_point(key, message, nonce):
    """R + e*P, or None if there is no R or no P."""
    r, p = decompress(b"\2" + nonce), decompress(b"\2" + key)
    e = scalar(tagged("BIP0340/challenge", nonce + key + message)) % N
    return add(r, multiply(e, p)) if r and p else None


def bip340_valid(key, message, signature):
    s, point = scalar(signature[32:]), signed_point(key, message, signature[:32])
    return len(signature) == 64 and s < N and point is not None and multiply(s, G) == point


def epsilon(pre):
    return 1 if pre[0] == 2 else -1


def pre_signature_valid(key, message, adaptor, pre):
    s, point = scalar(pre[33:]), signed_point(key, message, pre[1:33])
    if pre[0] not in (2, 3) or not 0 < s < N or point is None:
        return False
    return multiply(s, G) == add(point, multiply(-epsilon(pre) % N, decompress(adaptor)))


def complete(pre, t):
    return pre[1:33] + ((scalar(pre[33:]) + epsilon(pre) * t) % N).to_bytes(32, "big")


def extract(pre, signature):
    return epsilon(pre) * (scalar(signature[32:]) - scalar(pre[33:])) % N


# Ed25519. A point is (x, y), and (0, 1) is the neutral one.

Q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, Q) % Q


def ed_add(a, b):
    k = D * a[0] * b[0] * a[1] * b[1]
    return ((a[0] * b[1] + b[0] * a[1]) * pow(1 + k, -1, Q) % Q,
            (a[1] * b[1] + a[0] * b[0]) * pow(1 - k, -1, Q) % Q)


def ed_multiply(k, point):
    return multiply(k, point, ed_add, (0, 1))


def ed_decode(data):
    """The point of 32 bytes, or None if there is none or it has a small order."""
    number = int.from_bytes(data, "little")
    y, sign = number % 2**255, number >> 255
    square = (y * y - 1) * pow(D * y * y + 1, -1, Q) % Q
    x = pow(square, (Q + 3) // 8, Q)
    if (x * x - square) % Q:
        x = x * pow(2, (Q - 1) // 4, Q) % Q
    if y >= Q or (x * x - square) % Q or ed_multiply(8, (x, y)) == (0, 1):
        return None
    return Q - x if x % 2 != sign else x, y


def ed_problems(key, message, signature):
    """Every rule of the strict verification that a signature breaks."""
    a, r, s = ed_decode(key), ed_decode(signature[:32]), int.from_bytes(signature[32:], "little")
    if a is None or r is None:
        return ["signature: point"]
    base = ed_decode(b"\x58" + b"\x66" * 31)
    k = int.from_bytes(hashlib.sha512(signature[:32] + key + message).digest(), "little") % L
    return broken({"signature: scalar": s < L,
                   "signature: equation": ed_multiply(s, base) == ed_add(r, ed_multiply(k, a))})


# JSON and the encoding. A type is the name of a number, a count of bytes, "bytes" for any count
# of them, a tuple of names that are numbered from 1, a dict of fields in the order of the
# encoding, a function that gives this dict for a value, or a list with the type of its items.

PROFILES = ("v1a", "v1b")
PARTY = {"identity": 32, "account": 20}
ENTRY = {"token": 10, "amount": "u128", "expiry": "i64"}
LEG = {"token": 10, "amount": "u128", "lock_key": 32, "expiry": "i64"}
WINDOWS = {"confirm": "u64", "skew": "u64", "alice_window": "u64"}
BITCOIN = {"network": ("regtest", "signet"), "genesis": 32, "alice_key": 32, "bob_key": 32,
           "amount_sat": "u64", "locktime": "u32", "bob_output_key": 32, "alice_output_key": 32,
           "fee_sat": "u64", "confirmations": "u32"}
COMMON = {"version": "u8", "profile": PROFILES, "session": 32, "chain_id": "u64", "genesis": 32,
          "confirmations": "u64", "alice": PARTY, "bob": PARTY, "adaptor": 33}
V1A = {"long": LEG, "short": LEG, "timing": {**WINDOWS, "bob_window": "u64"}}
V1B = {"nom": ENTRY, "bitcoin": BITCOIN,
       "timing": {**WINDOWS, "btc_confirm": "u64", "btc_window": "u64"}}


def AGREEMENT(value):
    return {**COMMON, **(V1B if value.get("profile") == "v1b" else V1A)}


REASONS = ("declined", "timing", "invalid_entry", "invalid_pre_signature", "conflict")
FUNDED = {"entry_id": 32, "pre_signature": 65}
# For each message: who sends it, in which profiles, and its fields.
MESSAGES = {
    "offer": ("alice", PROFILES, {"agreement": AGREEMENT}),
    "accept": ("bob", PROFILES, {}),
    "long_funded": ("alice", ("v1a",), FUNDED),
    "short_funded": ("bob", ("v1a",), FUNDED),
    "abort": ("both", PROFILES, {"reason": REASONS}),
    "btc_funded": ("alice", ("v1b",), {"funding": "bytes", "template": "bytes", "vout": "u32",
                                       "pre_signature": 65}),
    "nom_funded": ("bob", ("v1b",), {"entry_id": 32}),
}


def BODY(value):
    fields = [message[2] for kind, message in MESSAGES.items() if kind == value.get("kind")]
    return {"kind": tuple(MESSAGES), **(fields[0] if fields else {})}


SIGNED = {"version": "u8", "session": 32, "agreement": 32, "sequence": "u64", "sender": 32,
          "body": BODY}
ENVELOPE = {**SIGNED, "signature": 64}
CALL = {"version": "u8", "caller": 32, "took": ["u64"], "signature": 64}


def load(text):
    def fields(pairs):
        if len(dict(pairs)) != len(pairs):
            raise Refused("the same field twice")
        return dict(pairs)

    def number(digits):
        """The integer. Any other spelling becomes a list, which every type refuses."""
        return int(digits) if re.fullmatch("0|-?[1-9][0-9]*", digits) else [digits]

    return json.loads(text, object_pairs_hook=fields, parse_int=number, parse_float=number,
                      parse_constant=number)


def read(kind, value, where):
    def need(kept, rule, name=where):
        if not kept:
            raise Refused(f"{rule}: {name}")

    if callable(kind) or type(kind) is dict:
        need(type(value) is dict, "not an object")
        fields = kind(value) if callable(kind) else kind
        for name in value:
            need(name in fields, "unknown field", f"{where}.{name}")
        for name in fields:
            need(name in value, "missing field", f"{where}.{name}")
        return {name: read(fields[name], value[name], f"{where}.{name}") for name in fields}
    if type(kind) is list:
        need(type(value) is list, "not a list")
        return [read(kind[0], item, f"{where}[]") for item in value]
    if type(kind) is tuple:
        need(value in kind, "unknown name")
        return value
    if kind == "u128":
        need(type(value) is str and re.fullmatch("0|[1-9][0-9]*", value), "not an amount")
        need(int(value) < 2**128, "not an amount")
        return int(value)
    if kind == "bytes" or type(kind) is int:
        need(type(value) is str and re.fullmatch("[0-9a-f]*", value), "not lowercase hexadecimal")
        need(len(value) % 2 == 0 and kind in ("bytes", len(value) // 2), "wrong length")
        return bytes.fromhex(value)
    low, size = -2**63 if kind == "i64" else 0, 2 ** int(kind[1:])
    need(type(value) is int and low <= value < low + size, "not a number of its type")
    return value


def pack(kind, value):
    if callable(kind) or type(kind) is dict:
        fields = kind(value) if callable(kind) else kind
        return b"".join(pack(fields[name], value[name]) for name in fields)
    if type(kind) is list:
        return pack("u64", len(value)) + b"".join(pack(kind[0], item) for item in value)
    if type(kind) is tuple:
        return bytes([kind.index(value) + 1])
    if kind == "bytes":
        return pack("u32", len(value)) + value
    if type(kind) is int:
        return value
    return value.to_bytes(int(kind[1:]) // 8, "big", signed=kind == "i64")


# The agreement


def digest(agreement):
    return sha256(b"Zenon/PTLC/swap/agreement/v1\0" + pack(AGREEMENT, agreement))


def broken(rules):
    return [name for name, kept in rules.items() if not kept]


def rules(a):
    """Each rule of an agreement, and whether this one keeps it. Those for a new swap only have
    names that begin with `new`."""
    v1a, timing, btc = a["profile"] == "v1a", a["timing"], a.get("bitcoin")
    confirm, skew = timing["confirm"], timing["skew"]
    alice, bob = a["alice"], a["bob"]
    accounts = [alice["account"], bob["account"]]
    legs = [a["long"], a["short"]] if v1a else [a["nom"]]
    kept = {
        "version": a["version"] in ((1, 2) if v1a else (1,)),
        "session": any(a["session"]),
        "chain_id": a["chain_id"] != 0,
        "genesis": any(a["genesis"]),
        "confirmations": 1 <= a["confirmations"] <= 1000,
        "accounts begin with zero": all(account[0] == 0 for account in accounts),
        "accounts are not zero": all(any(account[1:]) for account in accounts),
        "accounts differ": accounts[0] != accounts[1],
        "identities": all(ed_decode(party["identity"]) for party in (alice, bob)),
        "identities differ": alice["identity"] != bob["identity"],
        "adaptor": decompress(a["adaptor"]) is not None,
        "tokens": all(any(leg["token"]) for leg in legs),
        "amounts": all(leg["amount"] != 0 for leg in legs),
        "expiries": all(1 <= leg["expiry"] <= 2**40 for leg in legs),
        "365 days": max(timing.values()) <= 365 * 86400,
        "confirm": confirm != 0,
        "alice_window": timing["alice_window"] > confirm + skew,
    }
    if v1a:
        keys = [leg["lock_key"] for leg in legs]
        window, last = timing["bob_window"], a["long"]["expiry"]
        kept["bob_window"] = window > skew
        kept["long.expiry"] = a["short"]["expiry"] + confirm + window <= last
    else:
        keys = [btc[k] for k in ("alice_key", "bob_key", "bob_output_key", "alice_output_key")]
        window, last = timing["btc_window"], btc["locktime"]
        if btc["network"] == "signet":
            last -= 7200
        kept["btc_window"] = window > skew
        kept["refundable"] = a["nom"]["expiry"] + confirm + window <= last
        kept["btc_confirm"] = timing["btc_confirm"] != 0
        kept["amount_sat"] = btc["amount_sat"] <= 21_000_000 * 10**8
        kept["fee_sat"] = btc["fee_sat"] != 0
        kept["fee_sat + 330"] = btc["fee_sat"] + 330 <= btc["amount_sat"]
        kept["locktime"] = btc["locktime"] >= 500_000_000
        kept["bitcoin.genesis"] = any(btc["genesis"])
        kept["bitcoin.confirmations"] = 1 <= btc["confirmations"] <= 100
    kept["keys are points"] = all(decompress(b"\2" + key) for key in keys)
    kept["keys differ"] = keys[0] != keys[1]
    kept["new: confirm"] = confirm >= 10 * a["confirmations"]
    if v1a:
        kept["new: version"] = a["version"] == 2
    else:
        kept["new: output keys"] = locked_output(btc)["key"] not in keys[2:]
    return kept


def times(a):
    timing, confirm, v1a = a["timing"], a["timing"]["confirm"], a["profile"] == "v1a"
    expiry = a["short" if v1a else "nom"]["expiry"]
    bob_funds = expiry - confirm - timing["alice_window"]
    result = {
        "alice_funds_before": bob_funds - (confirm if v1a else timing["btc_confirm"]),
        "bob_funds_before": bob_funds,
        "alice_shows_t_before": expiry - confirm - timing["skew"],
        "bob_takes_back_from": expiry + timing["skew"],
    }
    if v1a:
        result["alice_takes_back_from"] = a["long"]["expiry"] + timing["skew"]
    return result


# The PTLC contract

CONTRACT = bytes.fromhex("01b3b6e5adcb4c15ff06318c6318c6318c6318c6")


def sha3(data):
    return hashlib.sha3_256(data).digest()


def call(function, head, data):
    """The call data of a function with one argument of type `bytes`, whose offset is in `head`."""
    words = b"".join(value.to_bytes(32, "big") for value in [*head, len(data)])
    return sha3(function)[:4] + words + data + bytes(-len(data) % 32)


# Bitcoin. An input is (txid, vout, script, sequence), and an output is (value, script).


def little(value, size):
    return value.to_bytes(size, "little")


def sized(data):
    size = len(data)
    return (bytes([size]) if size < 253 else b"\xfd" + little(size, 2)) + data


def write_outputs(tx):
    return b"".join(little(value, 8) + sized(script) for value, script in tx["outputs"])


def write_transaction(tx, witnesses=()):
    data = little(tx["version"], 4) + (b"\0\1" if any(witnesses) else b"")
    data += bytes([len(tx["inputs"])])
    for txid, vout, script, sequence in tx["inputs"]:
        data += txid + little(vout, 4) + sized(script) + little(sequence, 4)
    data += bytes([len(tx["outputs"])]) + write_outputs(tx)
    if any(witnesses):
        for items in witnesses:
            data += bytes([len(items)]) + b"".join(map(sized, items))
    return data + little(tx["locktime"], 4)


def read_transaction(data):
    stream = io.BytesIO(data)

    def number(size):
        return int.from_bytes(stream.read(size), "little")

    def count():
        first = number(1)
        return first if first < 253 else number(2)

    def item():
        return stream.read(count())

    tx, witnesses = {"version": number(4)}, []
    has_witness = data[4:6] == b"\0\1" and stream.read(2)
    tx["inputs"] = [(stream.read(32), number(4), item(), number(4)) for _ in range(count())]
    tx["outputs"] = [(number(8), item()) for _ in range(count())]
    if has_witness:
        witnesses = [[item() for _ in range(count())] for _ in tx["inputs"]]
    tx["locktime"] = number(4)
    check("a transaction, written again", write_transaction(tx, witnesses).hex(), data.hex())
    return tx, witnesses


def locked_output(btc):
    internal = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
    locktime = little(btc["locktime"], btc["locktime"].bit_length() // 8 + 1)
    claim = sized(btc["alice_key"]) + b"\xad" + sized(btc["bob_key"]) + b"\xac"
    refund = sized(locktime) + b"\xb1\x75" + sized(btc["alice_key"]) + b"\xac"
    claim_leaf, refund_leaf = (tagged("TapLeaf", b"\xc0" + sized(s)) for s in (claim, refund))
    root = tagged("TapBranch", min(claim_leaf, refund_leaf) + max(claim_leaf, refund_leaf))
    tweak = scalar(tagged("TapTweak", internal + root))
    point = compress(add(decompress(b"\2" + internal), multiply(tweak, G)))
    return {"claim": claim, "refund": refund, "claim_leaf": claim_leaf,
            "refund_leaf": refund_leaf, "key": point[1:], "script": b"\x51" + sized(point[1:]),
            "control": bytes([0xC0 + point[0] % 2]) + internal}


def spend(btc, txid, vout, key, sequence, locktime):
    output = (btc["amount_sat"] - btc["fee_sat"], b"\x51" + sized(key))
    return {"version": 2, "inputs": [(txid, vout, b"", sequence)], "outputs": [output],
            "locktime": locktime}


def leaf_digest(tx, leaf, value, script):
    """BIP341 and BIP342 for the only input: default hash type and no annex."""
    txid, vout, _, sequence = tx["inputs"][0]
    data = b"\0\0" + little(tx["version"], 4) + little(tx["locktime"], 4)
    data += sha256(txid + little(vout, 4)) + sha256(little(value, 8)) + sha256(sized(script))
    data += sha256(little(sequence, 4)) + sha256(write_outputs(tx))
    return tagged("TapSighash", data + b"\2" + bytes(4) + leaf + b"\0" + b"\xff" * 4)


# The envelope


def envelope_problems(value, agreement, sender):
    """Every rule that keeps the other party from taking this as a message of `sender`."""
    other = {"alice": "bob", "bob": "alice"}[sender]
    try:
        envelope = read(ENVELOPE, value, "envelope")
    except Refused as refusal:
        return [str(refusal)]
    body, identity = envelope["body"], envelope["sender"]
    allowed, profiles, _ = MESSAGES[body["kind"]]
    signed = b"Zenon/PTLC/swap/envelope/v1\0" + pack(SIGNED, envelope)
    return broken({
        "version": envelope["version"] == 1,
        "session": envelope["session"] == agreement["session"],
        "agreement": envelope["agreement"] == digest(agreement),
        "sender: the receiver": identity != agreement[other]["identity"],
        "sender: a stranger": identity in [agreement[p]["identity"] for p in (sender, other)],
        "message: of the other profile": agreement["profile"] in profiles,
        "message: of the other party": allowed != other,
        "offer: another agreement": body.get("agreement", agreement) == agreement,
    }) + ed_problems(identity, signed, envelope["signature"])


# The checks


def check_agreement(name, swap):
    a = read(AGREEMENT, swap["agreement"], "agreement")
    t = scalar(read(32, swap["t"], "t"))
    check(f"{name}: profile", a["profile"], name)
    check(f"{name}: encoding", swap["encoding"], pack(AGREEMENT, a).hex())
    check(f"{name}: digest", swap["digest"], digest(a).hex())
    check(f"{name}: broken rules", broken(rules(a)), [])
    check_fields(f"{name}, times", swap["times"], times(a))
    check(f"{name}: t is a scalar", 0 < t < N)
    check(f"{name}: adaptor", a["adaptor"].hex(), compress(multiply(t, G)).hex())
    return a, t


def check_messages(name, swap, a):
    """Returns the body of each kind."""
    sent, bodies, reasons = {"alice": 0, "bob": 0}, {}, set()
    for message in swap["messages"]:
        sender, envelope = message["from"], message["envelope"]
        what = f"{name}, message {sent[sender]} of {sender}"
        check(f"{what}: broken rules", envelope_problems(envelope, a, sender), [])
        check(f"{what}: size", len(json.dumps(envelope)) <= 65536)
        check(f"{what}: sequence", envelope["sequence"], sent[sender])
        body = read(BODY, envelope["body"], "body")
        check(f"{what}: encoding", message["encoding"], pack(BODY, body).hex())
        check(f"{what}: fields", sorted(message), ["encoding", "envelope", "from"])
        sent[sender] += 1
        bodies[body["kind"]] = body
        reasons.add(body.get("reason"))
    kinds = [kind for kind, (_, profiles, _) in MESSAGES.items() if name in profiles]
    check(f"{name}: kinds of messages", sorted(bodies), sorted(kinds))
    check(f"{name}: reasons", reasons, {None, *REASONS})
    return bodies


def check_adaptor(what, key, message, a, t, pre, signature):
    check(f"{what}: pre-signature", pre_signature_valid(key, message, a["adaptor"], pre))
    check(f"{what}: completed signature", signature.hex(), complete(pre, t).hex())
    check(f"{what}: valid signature", bip340_valid(key, message, signature))
    check(f"{what}: t computed back", extract(pre, signature), t)


def lock_of(a, leg):
    """The lock of a v1a entry: the key of its funder plus a hash of the agreement."""
    key = a[leg]["lock_key"]
    h = scalar(sha256(b"Zenon/PTLC/swap/lock/v2\0" + digest(a)
                      + bytes([{"long": 1, "short": 2}[leg]]) + key))
    check(f"the hash in the lock of the {leg} leg is below n", h < N)
    return compress(add(decompress(b"\2" + key), multiply(h, G)))[1:]


def check_entries(name, swap, a, t, bodies):
    to = {"long": "bob", "short": "alice"} if name == "v1a" else {"nom": "alice"}
    check(f"{name}: legs", [entry["leg"] for entry in swap["entries"]], list(to))
    for entry in swap["entries"]:
        what, leg = f"{name}, entry {entry['leg']}", a[entry["leg"]]
        body, destination = bodies[entry["leg"] + "_funded"], a[to[entry["leg"]]]["account"]
        entry_id = body["entry_id"]
        expected = {"leg": entry["leg"], "id": entry_id}
        if name == "v1a":
            point_type, lock = 1, lock_of(a, entry["leg"])
            signature = read(64, entry["signature"], "signature")
            message = sha3(b"zenon-ptlc-unlock:v1" + pack("u64", a["chain_id"]) + CONTRACT
                           + bytes([point_type]) + entry_id + destination)
            check_adaptor(what, lock, message, a, t, body["pre_signature"], signature)
            expected.update(lock=lock, message=message, signature=signature)
        else:
            point_type, lock, signature = 2, a["adaptor"], t.to_bytes(32, "big")
        head = [leg["expiry"], point_type, 4 * 32, scalar(destination)]
        expected["create"] = call(b"Create(int64,uint8,bytes,address)", head, lock)
        expected["unlock"] = call(b"Unlock(hash,bytes)", [scalar(entry_id), 2 * 32], signature)
        check_fields(what, entry, expected)


def check_bitcoin(given, a, t, body):
    btc, output, vout = a["bitcoin"], locked_output(a["bitcoin"]), body["vout"]
    locked = (btc["amount_sat"], output["script"])
    funding, _ = read_transaction(body["funding"])
    txid = sha256(sha256(write_transaction(funding)))
    check("funding: size", len(body["funding"]) <= 30_000)
    check("funding: not a coinbase", all(any(item[0]) for item in funding["inputs"]))
    check("funding: locked output", locked in funding["outputs"])
    check("funding: vout", vout, funding["outputs"].index(locked))

    claim = spend(btc, txid, vout, btc["bob_output_key"], 0xFFFFFFFF, 0)
    claim_digest = leaf_digest(claim, output["claim_leaf"], *locked)
    check("claim: template", body["template"].hex(), write_transaction(claim).hex())
    alice = read(64, given["alice_signature"], "alice_signature")
    check_adaptor("claim", btc["alice_key"], claim_digest, a, t, body["pre_signature"], alice)
    bob = read_transaction(bytes.fromhex(given["claim"]))[1][0][0]
    check("claim: signature of Bob", bip340_valid(btc["bob_key"], claim_digest, bob))
    witness = [bob, alice, output["claim"], output["control"] + output["refund_leaf"]]

    refund = spend(btc, txid, vout, btc["alice_output_key"], 0xFFFFFFFE, btc["locktime"])
    refund_digest = leaf_digest(refund, output["refund_leaf"], *locked)
    back = read_transaction(bytes.fromhex(given["refund"]))[1][0][0]
    check("refund: signature", bip340_valid(btc["alice_key"], refund_digest, back))
    refund_witness = [back, output["refund"], output["control"] + output["claim_leaf"]]

    check_fields("bitcoin", given, {
        "claim_script": output["claim"], "refund_script": output["refund"],
        "output_script": output["script"], "funding_txid": txid[::-1],
        "claim_digest": claim_digest, "alice_signature": alice,
        "claim": write_transaction(claim, [witness]),
        "refund": write_transaction(refund, [refund_witness])})


# For each `why` of a refused agreement: the rules that it is about. A `form` is refused while
# it is read, and names the field.
BREAKS = {
    "version": ("version",),
    "first version": ("new: version",),
    "session": ("session",),
    "chain": ("chain_id", "genesis", "bitcoin.genesis"),
    "confirmations": ("confirmations", "bitcoin.confirmations"),
    "confirm": ("new: confirm",),
    "account": ("accounts begin with zero", "accounts are not zero", "accounts differ"),
    "identity": ("identities", "identities differ"),
    "point": ("adaptor", "keys are points"),
    "lock keys": ("keys differ",),
    "signing keys": ("keys differ",),
    "token": ("tokens",),
    "amount": ("amounts", "amount_sat"),
    "expiry": ("expiries",),
    "fee": ("fee_sat", "fee_sat + 330"),
    "locktime": ("locktime",),
    "own output": ("new: output keys",),
    "timing": ("365 days", "confirm", "alice_window", "bob_window", "btc_window", "btc_confirm"),
    "time to answer": ("long.expiry", "refundable"),
}


def broken_when_changed(agreement, changes):
    """The rules that the changed agreement breaks, or `form` if it cannot be read."""
    changed = copy.deepcopy(agreement)
    for field, value in changes.items():
        *path, last = field.split(".")
        place = changed
        for name in path:
            place = place[name]
        check(f"{field} is a field", last in place or last == "unknown")
        place[last] = value
        if value is None:
            del place[last]
    try:
        return broken(rules(read(AGREEMENT, changed, "agreement")))
    except Refused:
        return ["form"]


def is_at_an_edge(agreement, changes, problems):
    """Whether one of the values, one lower or one higher, comes to something else."""
    for field, value in changes.items():
        if field == "bitcoin.network":
            continue
        for step in (-1, 1):
            beside = {**changes, field: type(value)(int(value) + step)}
            if broken_when_changed(agreement, beside) != problems:
                return True
    return False


def check_changed_agreements(fixture, agreements):
    examples = set()
    for case in fixture["accepted_agreements"]:
        agreement, changes = agreements[case["profile"]], case["changes"]
        what = f"accepted, {case['profile']} {changes}"
        problems = broken_when_changed(agreement, changes)
        check(f"{what}: fields", sorted(case), ["changes", "new_only", "profile"])
        check(f"{what}: for a swap under way",
              [name for name in problems if not name.startswith("new")], [])
        check(f"{what}: new_only", case["new_only"], problems != [])
        check(f"{what}: is at the edge of a rule", is_at_an_edge(agreement, changes, problems))
    for case in fixture["refused_agreements"]:
        what = f"refused, {case['profile']} {case['changes']}"
        problems = broken_when_changed(agreements[case["profile"]], case["changes"])
        check(f"{what}: fields", sorted(case), ["changes", "new_only", "profile", "why"])
        check(f"{what}: is refused", problems != [])
        always = [name for name in problems if not name.startswith("new")]
        about = BREAKS.get(case["why"], (case["why"],))
        check(f"{what}: other rules than {case['why']}", set(always or problems) - set(about),
              set())
        check(f"{what}: new_only", case["new_only"], always == [])
        examples.update(problems)
    for name, agreement in agreements.items():
        without = set(rules(read(AGREEMENT, agreement, name))) - examples
        check(f"{name}: rules without a refused example", without, set())


# For each `why`: the only rule that the envelope breaks, and the fields in which it differs
# from the `accept` of the same swap.
WHY = {
    "another version": ("version", "version signature"),
    "another session": ("session", "session signature"),
    "another agreement": ("agreement", "agreement signature"),
    "the receiver's own": ("sender: the receiver", "sender signature"),
    "someone else's": ("sender: a stranger", "sender signature"),
    "an offer from Bob": ("message: of the other party", "body signature"),
    "an offer of other terms": ("offer: another agreement", "body sender signature"),
    "Alice's message from Bob": ("message: of the other party", "body signature"),
    "Bob's message from Alice": ("message: of the other party", "sender signature"),
    "a message of the other profile": ("message: of the other profile", "body signature"),
    "another sequence number": ("signature: equation", "sequence"),
    "another message": ("signature: equation", "body"),
    "a changed signature": ("signature: equation", "signature"),
    "a scalar that is not reduced": ("signature: scalar", "signature"),
    "an unknown field": ("unknown field: envelope.unknown", "unknown"),
    "an unknown field in the message": ("unknown field: envelope.body.unknown", "body"),
    "a missing field": ("missing field: envelope.sequence", "sequence"),
    "a short session": ("wrong length: envelope.session", "session"),
    "uppercase digits": ("not lowercase hexadecimal: envelope.signature", "signature"),
    "an unknown message": ("unknown name: envelope.body.kind", "body"),
}


def check_refused_envelopes(cases, swap):
    a = read(AGREEMENT, swap["agreement"], "agreement")
    accept = swap["messages"][1]["envelope"]
    check("refused envelopes: each why", sorted(case["why"] for case in cases), sorted(WHY))
    for case in cases:
        what, envelope = f"refused envelope, {case['why']}", case["envelope"]
        rule, fields = WHY[case["why"]]
        check(f"{what}: fields", sorted(case), ["envelope", "from", "why"])
        check(f"{what}: broken rules", envelope_problems(envelope, a, case["from"]), [rule])
        differs = {name for name in {**accept, **envelope}
                   if accept.get(name) != envelope.get(name)}
        check(f"{what}: differs in", differs, set(fields.split()))


def check_calls(cases, swap):
    a = read(AGREEMENT, swap["agreement"], "agreement")
    check("calls: from each party", [case["from"] for case in cases], ["bob", "alice"])
    check("calls: with and without numbers", [case["call"]["took"] == [] for case in cases],
          [True, False])
    for case in cases:
        what, other = f"call from {case['from']}", {"alice": "bob", "bob": "alice"}[case["from"]]
        call = read(CALL, case["call"], "call")
        signed = (b"Zenon/PTLC/swap/call/v1\0" + pack("u8", call["version"]) + call["caller"]
                  + a[other]["identity"] + pack(CALL["took"], call["took"]))
        check(f"{what}: fields", sorted(case), ["call", "from"])
        check(f"{what}: version", call["version"], 1)
        check(f"{what}: caller", call["caller"].hex(), a[case["from"]]["identity"].hex())
        check(f"{what}: signature", ed_problems(call["caller"], signed, call["signature"]), [])


def main():
    fixture = load(FIXTURE.read_text(encoding="utf-8"))
    check("the fields of the fixture", sorted(fixture), [
        "about", "accepted_agreements", "calls", "refused_agreements", "refused_envelopes",
        "swaps"])
    check("the profiles", [swap["profile"] for swap in fixture["swaps"]], list(PROFILES))
    swaps = dict(zip(PROFILES, fixture["swaps"]))
    parts = ["agreement", "digest", "encoding", "entries", "messages", "profile", "t", "times"]
    for name, swap in swaps.items():
        extra = ["bitcoin"] if name == "v1b" else []
        check(f"the fields of {name}", sorted(swap), sorted(parts + extra))
        a, t = check_agreement(name, swap)
        print(f"{name} agreement: encoding, digest, rules, times and t")
        bodies = check_messages(name, swap, a)
        print(f"{name} messages: {len(swap['messages'])}, with encodings and signatures")
        check_entries(name, swap, a, t, bodies)
        print(f"{name} entries: {len(swap['entries'])}, with calls, signatures and t")
    check_bitcoin(swaps["v1b"]["bitcoin"], a, t, bodies["btc_funded"])
    print("v1b bitcoin: scripts, output, funding, claim, refund, signatures and t")
    check_changed_agreements(fixture, {name: swaps[name]["agreement"] for name in PROFILES})
    print(f"accepted agreements: {len(fixture['accepted_agreements'])}, each at the edge of a rule")
    print(f"refused agreements: {len(fixture['refused_agreements'])}, and every rule has one")
    check_refused_envelopes(fixture["refused_envelopes"], swaps["v1a"])
    print(f"refused envelopes: {len(fixture['refused_envelopes'])}, each for its reason")
    check_calls(fixture["calls"], swaps["v1a"])
    print(f"calls: {len(fixture['calls'])}, with signatures")
    print(f"{checks} checks passed")


if __name__ == "__main__":
    try:
        main()
    except (Refused, LookupError, TypeError, ValueError, AttributeError) as error:
        sys.exit(f"MISMATCH: a value cannot be read ({type(error).__name__}: {error})")
