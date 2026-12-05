#!/usr/bin/env python3
"""Bind one planned momentum page to its retained exchange and selected producer keys."""

import argparse
import base64
import hashlib
import json
from pathlib import Path

from capture_candidate_page import selected_capture_page
from capture_page import MAX_REQUEST_BYTES, check_page, checked_result, unique_object
from prepare_archive_review import (
    MAX_CONFIG_BYTES, MAX_REPLY_BYTES, check_hash, check_keys, check_momentum, check_number, read_file, read_pinned,
)
from runner import Refused, require


def load_json(body):
    return json.loads(body.decode("utf-8"), object_pairs_hook=unique_object)


def producer_selection(sampled, anchor, producers):
    digest = hashlib.sha256(b"Zenon/PTLC/NoM/producer-selection/v1\0")
    digest.update(bytes.fromhex(sampled["source_id"]))
    digest.update(sampled["chain_id"].to_bytes(8, "big"))
    digest.update(anchor["height"].to_bytes(8, "big"))
    digest.update(bytes.fromhex(anchor["hash"]))
    digest.update(len(producers).to_bytes(8, "big"))
    for producer in producers:
        point = producer["momentum"]
        digest.update(point["height"].to_bytes(8, "big"))
        digest.update(bytes.fromhex(point["hash"]))
        digest.update(bytes.fromhex(producer["public_key"]))
    return digest.hexdigest()


def check_producers(selected, sampled, anchor, end, rows):
    check_keys(selected, {"schema", "chain_id", "source_id", "anchor", "end", "producers"})
    require(selected["schema"] == "ptlc-nom-archive-producer-pins-v1"
            and type(selected["chain_id"]) is int and selected["chain_id"] == sampled["chain_id"]
            and selected["source_id"] == sampled["source_id"] and selected["anchor"] == anchor
            and selected["end"] == end, "Producer selection differs from the planned page")
    producers = selected["producers"]
    require(isinstance(producers, list) and len(producers) == len(rows), "Producer selection does not cover the page")
    for producer in producers:
        check_keys(producer, {"momentum", "public_key"})
        check_momentum(producer["momentum"])
        check_hash(producer["public_key"])
    ordered = sorted(producers, key=lambda producer: producer["momentum"]["height"])
    for selected_producer, row in zip(ordered, rows):
        require(selected_producer["momentum"] == {"height": row["height"], "hash": row["hash"]}
                and type(row["chainIdentifier"]) is int and row["chainIdentifier"] == sampled["chain_id"]
                and base64.b64decode(row["publicKey"], validate=True).hex() == selected_producer["public_key"],
                "Archive record differs from the selected producer")
    return ordered


def prepare(inputs):
    check_keys(inputs, {"schema", "capture_plan", "page", "request", "reply", "producers"})
    require(inputs["schema"] == "ptlc-nom-archive-page-input-v1", "Invalid archive page input schema")
    sampled = load_json(read_pinned(inputs["capture_plan"], MAX_CONFIG_BYTES))
    anchor, end, request, (request_id, start, count) = selected_capture_page(sampled, inputs["page"])
    check_hash(sampled["source_id"])
    check_number(sampled["chain_id"])
    require(read_pinned(inputs["request"], MAX_REQUEST_BYTES) == request,
            "Retained request differs from the capture plan")
    reply = read_pinned(inputs["reply"], MAX_REPLY_BYTES)
    require(check_page(reply, request_id, start, count, anchor["hash"]) == end["hash"],
            "Retained reply end differs from the capture plan")
    selected = load_json(read_pinned(inputs["producers"], MAX_CONFIG_BYTES))
    records = checked_result(reply, request_id)["list"]
    producers = check_producers(selected, sampled, anchor, end, records)
    manifest = {"schema": "ptlc-nom-momentum-page-v1", "chain_id": sampled["chain_id"], "end": end,
                "history": {"source_id": sampled["source_id"], "anchor": anchor, "producers": producers},
                "producer_selection": producer_selection(sampled, anchor, producers),
                "request_id": request_id, "request": inputs["request"]["path"], "reply": inputs["reply"]["path"],
                "exchange_sha256": {"request": inputs["request"]["sha256"], "reply": inputs["reply"]["sha256"]}}
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
    require(len(encoded) <= MAX_CONFIG_BYTES, "Prepared page exceeds the reader input bound")
    return encoded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    args = parser.parse_args()
    try:
        result = prepare(load_json(read_file(args.inputs, MAX_CONFIG_BYTES)))
    except (Refused, TypeError, KeyError, ValueError, OSError) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Archive page input unavailable") + "\n")
    print(result.decode("ascii"), end="")


if __name__ == "__main__":
    main()
