#!/usr/bin/env python3
"""Reproduce or package the qualified RC3 PTLC genesis for private retention."""

import argparse
import hashlib
import io
import json
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

from import_image import SOURCE, STOCK, open_pinned
from runner import PTLC_SPORK, REVISION, TREE, Refused, require


MAX_GENESIS_BYTES = 256 * 1024
QUALIFICATION = Path(__file__).resolve().parent.parent / "evidence/rc3-native-ptlc-genesis-candidate.json"
PREPARATION = QUALIFICATION.with_name("rc3-private-genesis-preparation.json")


def read_record(path):
    with path.open("rb") as stream:
        body = stream.read(64 * 1024 + 1)
    require(len(body) <= 64 * 1024, "Genesis record exceeds its bound")
    return json.loads(body)


def check_native_qualification(qualification):
    pins = qualification["source_pins"]
    require(qualification["schema"] == "ptlc-rc3-native-genesis-candidate-v1"
            and qualification["source_revision"] == REVISION and qualification["source_tree"] == TREE
            and pins["source_archive_sha256"] == SOURCE[1]
            and qualification["test_command"]["actual_exit"] == 0
            and qualification["test_command"]["output_complete"] is True,
            "Native genesis qualification differs")


def candidate_genesis(source, qualification):
    check_native_qualification(qualification)
    with open_pinned(source, *SOURCE) as original, zipfile.ZipFile(original) as archive:
        entry = archive.getinfo(STOCK + "genesis.json")
        require(0 < entry.file_size <= MAX_GENESIS_BYTES
                and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG),
                "Stock genesis entry differs")
        raw = archive.read(entry)
    require(hashlib.sha256(raw).hexdigest() == qualification["stock_genesis_sha256"],
            "Stock genesis digest differs")

    candidate = json.loads(raw)
    stock_chain = candidate["ChainIdentifier"]
    test_chain = qualification["candidate_chain_id"]
    require(stock_chain == qualification["stock_chain_id"] and type(test_chain) is int
            and test_chain > 1 and test_chain != stock_chain, "Candidate chain identifier differs")
    sporks = candidate["SporkConfig"]["Sporks"]
    require(all(spork["id"] != PTLC_SPORK for spork in sporks), "Stock genesis already seeds PTLC")
    candidate["ChainIdentifier"] = test_chain
    sporks.append({
        "id": PTLC_SPORK,
        "name": "PTLC local fixture",
        "description": "Isolated RC3 genesis qualification",
        "activated": True,
        "enforcementHeight": qualification["enforcement_height"],
    })
    # The native test marshals top-level RawMessage values in key order.
    ordered = dict(sorted(candidate.items()))
    wire = json.dumps(ordered, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    require(len(wire) <= MAX_GENESIS_BYTES
            and hashlib.sha256(wire).hexdigest() == qualification["candidate_genesis_sha256"],
            "Candidate bytes differ from the native qualification")
    return wire


def genesis_layer(path, qualification, preparation):
    check_native_qualification(qualification)
    digest = qualification["candidate_genesis_sha256"]
    size = preparation["candidate_genesis_bytes"]
    require(preparation["schema"] == "ptlc-rc3-private-genesis-preparation-v1"
            and preparation["candidate_genesis_sha256"] == digest
            and preparation["genesis_momentum"] == qualification["candidate_genesis_momentum"]
            and preparation["chain_id"] == qualification["candidate_chain_id"]
            and type(size) is int and 0 < size <= MAX_GENESIS_BYTES,
            "Genesis preparation and native qualification differ")
    with open_pinned(path, size, digest) as stream:
        wire = stream.read(size)
    require(hashlib.sha256(wire).hexdigest() == digest, "Candidate genesis changed during read")

    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        entry = tarfile.TarInfo("devnet/genesis.json")
        entry.size = size
        entry.mode = 0o600
        archive.addfile(entry, io.BytesIO(wire))
    return layer.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--source", type=Path, help="Prepare genesis from the pinned source archive")
    source.add_argument("--layer-from", type=Path, help="Package the retained genesis in an uncompressed layer")
    args = parser.parse_args()
    try:
        qualification = read_record(QUALIFICATION)
        if args.layer_from is None:
            wire = candidate_genesis(args.source, qualification)
        else:
            wire = genesis_layer(args.layer_from, qualification, read_record(PREPARATION))
    except (Refused, OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Genesis preparation input unavailable") + "\n")
    sys.stdout.buffer.write(wire)


if __name__ == "__main__":
    main()
