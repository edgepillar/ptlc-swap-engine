#!/usr/bin/env python3
"""Emit a Docker build context for the qualified local PTLC devnet image."""

import argparse
import hashlib
import io
import sys
import tarfile
from pathlib import Path

from import_image import open_pinned
from prepare_genesis import QUALIFICATION, read_record
from runner import REVISION, SHA256, TREE, Refused, require


LAYER = QUALIFICATION.with_name("rc3-private-genesis-layer.json")
BASE = QUALIFICATION.with_name("rc3-image-version.json")
MAX_LAYER_BYTES = 320 * 1024


def build_context(path, qualification, base):
    parent = base["image_id"]
    expected_layer = qualification["genesis_layer_diff_id"]
    genesis = qualification["candidate_genesis_sha256"]
    size = qualification["genesis_layer_bytes"]
    require(base["schema"] == "ptlc-rc3-docker-image-version-v1"
            and qualification["schema"] == "ptlc-rc3-private-genesis-layer-v1"
            and base["source_revision"] == qualification["source_revision"] == REVISION
            and base["source_tree"] == qualification["source_tree"] == TREE
            and parent == qualification["base_image_id"]
            and parent.startswith("sha256:") and SHA256.fullmatch(parent[7:])
            and expected_layer.startswith("sha256:") and SHA256.fullmatch(expected_layer[7:])
            and SHA256.fullmatch(genesis)
            and type(size) is int and 0 < size <= MAX_LAYER_BYTES,
            "Qualified candidate layer or base image differs")
    with open_pinned(path, size, expected_layer[7:]) as stream:
        layer = stream.read(size)
    require(hashlib.sha256(layer).hexdigest() == expected_layer[7:], "Candidate layer changed during read")

    dockerfile = (f"FROM {parent}\n"
                  "ADD genesis-layer.tar /\n"
                  f"LABEL org.zenon.ptlc.genesis-sha256={genesis}\n").encode("ascii")
    context = io.BytesIO()
    with tarfile.open(fileobj=context, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, body in (("Dockerfile", dockerfile), ("genesis-layer.tar", layer)):
            entry = tarfile.TarInfo(name)
            entry.size = len(body)
            entry.mode = 0o600
            archive.addfile(entry, io.BytesIO(body))
    return context.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--layer", required=True, type=Path)
    args = parser.parse_args()
    try:
        context = build_context(args.layer, read_record(LAYER), read_record(BASE))
    except (Refused, OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Candidate build context unavailable") + "\n")
    sys.stdout.buffer.write(context)


if __name__ == "__main__":
    main()
