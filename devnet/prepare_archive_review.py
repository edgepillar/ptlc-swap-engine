#!/usr/bin/env python3
"""Assemble an offline archive review from selected, retained page manifests."""

import argparse
import hashlib
import json
import os
import stat
from pathlib import Path

from capture_page import MAX_REQUEST_BYTES, MAX_U64, check_page, checked_request, unique_object
from prepare_genesis import MAX_GENESIS_BYTES
from runner import SHA256, Refused, require


MAX_CONFIG_BYTES = 32 * 1024
MAX_REPLY_BYTES = 512 * 1024
MAX_ARCHIVE_PAGES = 16
REVIEW_FIELDS = {"genesis_producers", "point_lock_credit", "short_handoff", "signed_account_send"}
REVIEW_OPTIONS = REVIEW_FIELDS | {"required_corroborating_source", "candidate_observation"}
PAGE_FIELDS = {"schema", "chain_id", "history", "end", "request_id", "request", "reply",
               "exchange_sha256", "producer_selection"}


def check_keys(value, required, optional=()):
    require(isinstance(value, dict) and required <= value.keys() <= required.union(optional),
            "Unexpected archive plan or manifest fields")


def check_hash(value):
    require(isinstance(value, str) and SHA256.fullmatch(value) and value != "0" * 64,
            "Invalid archive identity or digest")


def check_number(value):
    require(type(value) is int and 1 <= value <= MAX_U64, "Invalid archive number")


def check_momentum(value):
    check_keys(value, {"height", "hash"})
    check_number(value["height"])
    check_hash(value["hash"])


def read_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "Archive input exceeds the read bound")
        body = stream.read(limit + 1)
    require(len(body) == info.st_size, "Archive input size changed")
    return body


def read_pinned(reference, limit):
    check_keys(reference, {"path", "sha256"})
    check_hash(reference["sha256"])
    body = read_file(reference["path"], limit)
    require(hashlib.sha256(body).hexdigest() == reference["sha256"], "Archive input digest differs")
    return body


def check_exchange(exchange, anchor, end):
    digests = exchange["exchange_sha256"]
    check_keys(digests, {"request", "reply"})
    request = read_pinned({"path": exchange["request"], "sha256": digests["request"]}, MAX_REQUEST_BYTES)
    reply = read_pinned({"path": exchange["reply"], "sha256": digests["reply"]}, MAX_REPLY_BYTES)
    request_id, start, count = checked_request(request)
    require(type(exchange["request_id"]) is int and request_id == exchange["request_id"]
            and start == anchor["height"] + 1 and start + count - 1 == end["height"],
            "Archive request does not match the selected page")
    require(check_page(reply, request_id, start, count, anchor["hash"]) == end["hash"],
            "Archive reply end differs from the selected page")


def check_manifest(reference, plan, boundary):
    page = json.loads(read_pinned(reference, MAX_CONFIG_BYTES).decode("utf-8"), object_pairs_hook=unique_object)
    check_keys(page, PAGE_FIELDS, {"corroborating_exchange"})
    require(page["schema"] == "ptlc-nom-momentum-page-v1", "Invalid archive page schema")
    history = page["history"]
    check_keys(history, {"source_id", "anchor", "producers"})
    check_momentum(history["anchor"])
    check_momentum(page["end"])
    check_hash(page["producer_selection"])
    require(type(page["chain_id"]) is int and page["chain_id"] == plan["chain_id"]
            and history["source_id"] == plan["source_id"] and history["anchor"] == boundary,
            "Archive page source, chain or anchor differs")
    require(page["end"]["height"] <= plan["end"]["height"], "Archive page exceeds the selected end")
    require(isinstance(history["producers"], list) and 0 < len(history["producers"]) <= 129,
            "Invalid archive producer selection size")
    check_exchange(page, boundary, page["end"])
    if "required_corroborating_source" in plan:
        peer = page.get("corroborating_exchange")
        require(isinstance(peer, dict) and peer.get("source_id") == plan["required_corroborating_source"],
                "Archive page lacks the required corroborating source")
    if "corroborating_exchange" in page:
        peer = page["corroborating_exchange"]
        check_keys(peer, {"source_id", "request_id", "request", "reply", "exchange_sha256"})
        check_hash(peer["source_id"])
        require(peer["source_id"] != plan["source_id"] and peer["request_id"] != page["request_id"],
                "Archive corroboration requires a distinct source and request")
        check_exchange(peer, boundary, page["end"])
    return page


def prepare(plan):
    check_keys(plan, {"schema", "chain_id", "source_id", "anchor", "earlier", "end", "pages", "headers"}, REVIEW_OPTIONS)
    require(plan["schema"] == "ptlc-nom-archive-review-plan-v1", "Invalid archive review plan schema")
    check_number(plan["chain_id"])
    check_hash(plan["source_id"])
    if "required_corroborating_source" in plan:
        check_hash(plan["required_corroborating_source"])
        require(plan["required_corroborating_source"] != plan["source_id"],
                "Archive corroboration requires a distinct source")
    for name in ("anchor", "earlier", "end"):
        check_momentum(plan[name])
    require(plan["anchor"]["height"] <= plan["earlier"]["height"] < plan["end"]["height"],
            "Archive review prefixes are not ordered")
    require(isinstance(plan["headers"], list), "Invalid archive header selection")
    if not plan["headers"] and not any(key in plan for key in REVIEW_FIELDS - {"genesis_producers"}):
        require("genesis_producers" in plan and plan["anchor"]["height"] == 1
                and plan["earlier"] == plan["anchor"], "Header-free review requires a pinned genesis prefix")
    pages = plan["pages"]
    require(isinstance(pages, list) and 1 <= len(pages) <= MAX_ARCHIVE_PAGES,
            "Archive page count exceeds the plan bound")
    if "genesis_producers" in plan:
        read_pinned(plan["genesis_producers"], MAX_GENESIS_BYTES)

    first = check_manifest(pages[0], plan, plan["anchor"])
    boundary = first["end"]
    for page in pages[1:]:
        boundary = check_manifest(page, plan, boundary)["end"]
    require(boundary == plan["end"], "Archive pages do not cover the selected end")
    review = {**first, **{key: plan[key] for key in {"headers", "earlier", "end"}.union(REVIEW_OPTIONS) if key in plan}}
    review["schema"] = "ptlc-nom-momentum-archive-v1"
    if len(pages) > 1:
        review["first_page_end"] = first["end"]
        review["continuation_pages"] = pages[1:]
    encoded = json.dumps(review, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
    require(len(encoded) <= MAX_CONFIG_BYTES, "Prepared review exceeds the reader input bound")
    return encoded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    args = parser.parse_args()
    try:
        plan = json.loads(read_file(args.plan, MAX_CONFIG_BYTES).decode("utf-8"), object_pairs_hook=unique_object)
        result = prepare(plan)
    except (Refused, TypeError, KeyError, ValueError, OSError) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Archive review input unavailable") + "\n")
    print(result.decode("ascii"), end="")


if __name__ == "__main__":
    main()
