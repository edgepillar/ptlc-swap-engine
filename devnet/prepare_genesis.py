#!/usr/bin/env python3
"""Reproduce the qualified RC3 PTLC genesis bytes for private retention."""

import argparse
import hashlib
import json
import stat
import sys
import zipfile
from pathlib import Path

from import_image import SOURCE, STOCK, open_pinned
from runner import PTLC_SPORK, REVISION, TREE, Refused, require


MAX_GENESIS_BYTES = 256 * 1024
QUALIFICATION = Path(__file__).resolve().parent.parent / "evidence/rc3-native-ptlc-genesis-candidate.json"


def candidate_genesis(source, qualification):
    pins = qualification["source_pins"]
    require(qualification["schema"] == "ptlc-rc3-native-genesis-candidate-v1"
            and qualification["source_revision"] == REVISION and qualification["source_tree"] == TREE
            and pins["source_archive_sha256"] == SOURCE[1]
            and qualification["test_command"]["actual_exit"] == 0
            and qualification["test_command"]["output_complete"] is True,
            "Native genesis qualification differs")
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    args = parser.parse_args()
    try:
        with QUALIFICATION.open("rb") as stream:
            body = stream.read(64 * 1024 + 1)
        require(len(body) <= 64 * 1024, "Native qualification exceeds its bound")
        wire = candidate_genesis(args.source, json.loads(body))
    except (Refused, OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Genesis preparation input unavailable") + "\n")
    sys.stdout.buffer.write(wire)


if __name__ == "__main__":
    main()
