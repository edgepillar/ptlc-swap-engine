"""Recheck the public type-2 witness in the pinned console fixture."""

import argparse
import base64
import hashlib
import json
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from offline_session.nom_wire import decode_call


FIXTURE_BYTES = 115564
FIXTURE_SHA256 = "34ecd936d81475acf7c19508ff24f77c944b3984983bfbc3fd73b2474d88aad9"


def verify(path):
    with path.open("rb") as stream:
        raw = stream.read(FIXTURE_BYTES + 1)
    assert len(raw) == FIXTURE_BYTES
    assert hashlib.sha256(raw).hexdigest() == FIXTURE_SHA256
    rows = json.loads(raw)["result"]["list"]
    create_row = rows[3]["pairedAccountBlock"]
    unlock_row = rows[5]["pairedAccountBlock"]
    create = decode_call(base64.b64decode(create_row["data"], validate=True))
    unlock = decode_call(base64.b64decode(unlock_row["data"], validate=True))
    assert create["method"] == "Create" and create["point_type"] == 2
    assert unlock["method"] == "Unlock" and unlock["entry_id_hex"] == create_row["hash"]
    witness = bytes.fromhex(unlock["witness_hex"])
    point = bytes.fromhex(create["point_lock_hex"])
    assert len(witness) == 32 and len(point) == 33 and point[0] in (2, 3)
    derived = ec.derive_private_key(int.from_bytes(witness, "big"), ec.SECP256K1()).public_key()
    observed = derived.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    assert observed == point
    assert observed != bytes([point[0] ^ 1]) + point[1:]
    return {
        "schema": "ptlc-console-type-two-witness-readback-v1",
        "fixture_sha256": FIXTURE_SHA256,
        "create_row": 3,
        "contract_receive_row": 5,
        "point_type": 2,
        "direct_unlock_entry": "MATCH",
        "disclosed_witness_to_full_compressed_point": "MATCH",
        "opposite_parity": "REJECTED",
        "backend": "PyCA cryptography",
        "backend_version": cryptography.__version__,
        "momentum_placement": "NOT_PERFORMED",
        "independent_assessment": "UNFILLED",
        "application": "NO-GO",
        "core": "NO-GO",
    }


def main():
    if not __debug__:
        raise SystemExit("Witness readback requires assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    try:
        report = verify(args.fixture)
    except (AssertionError, OSError, ValueError, KeyError, TypeError, IndexError):
        parser.exit(1, "Could not verify the pinned type-2 witness.\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
