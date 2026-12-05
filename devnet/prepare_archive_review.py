#!/usr/bin/env python3
"""Assemble an offline archive review from selected, retained page manifests."""

import argparse
import hashlib
import json
import os
import stat
from pathlib import Path

from capture_page import (
    MAX_PTLC_ACCOUNT_REPLY_BYTES, MAX_REQUEST_BYTES, MAX_U64, PTLC_CONTRACT, check_page, checked_account_request,
    checked_ptlc_account_page, checked_ptlc_account_reply, checked_request, checked_result, unique_object,
)
from prepare_genesis import MAX_GENESIS_BYTES
from runner import ROLES, SHA256, Refused, require


MAX_CONFIG_BYTES = 32 * 1024
MAX_REPLY_BYTES = 512 * 1024
MAX_ARCHIVE_PAGES = 16
MAX_OBSERVATION_BYTES = 128 * 1024
ACCOUNT_CAPTURE_RECEIPT_SCHEMA = "ptlc-rc3-account-capture-receipt-v1"
REVIEW_FIELDS = {"genesis_producers", "point_lock_credit", "short_handoff", "signed_account_send"}
REVIEW_OPTIONS = REVIEW_FIELDS | {"required_corroborating_source", "candidate_observation"}
PLAN_OPTIONS = REVIEW_OPTIONS | {"candidate_capture_plans", "account_exchanges"}
PAGE_FIELDS = {"schema", "chain_id", "history", "end", "request_id", "request", "reply",
               "exchange_sha256", "producer_selection"}
SHORT_FUNDING_FIELDS = {"short_create", "short_create_receive", "short_create_receive_page"}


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
    check_keys(page, PAGE_FIELDS, {"corroborating_exchange", "producer_genesis_sha256"})
    require(page["schema"] == "ptlc-nom-momentum-page-v1", "Invalid archive page schema")
    history = page["history"]
    check_keys(history, {"source_id", "anchor", "producers"})
    check_momentum(history["anchor"])
    check_momentum(page["end"])
    check_hash(page["producer_selection"])
    if "producer_genesis_sha256" in page:
        check_hash(page["producer_genesis_sha256"])
        require(page["producer_genesis_sha256"] == plan.get("genesis_producers", {}).get("sha256"),
                "Archive page requires its original producer genesis")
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


def read_candidate_capture_plan(reference, plan, observation, source_id):
    capture = json.loads(read_pinned(reference, MAX_CONFIG_BYTES).decode("utf-8"), object_pairs_hook=unique_object)
    require(isinstance(capture, dict) and capture["schema"] == "ptlc-rc3-archive-capture-plan-v1"
            and capture["scope"] == "local_candidate_boundary_samples" and capture["action_permission"] == "none"
            and capture["source_id"] == source_id and capture["role"] in ROLES
            and type(capture["chain_id"]) is int and capture["chain_id"] == plan["chain_id"]
            and capture["anchor"] == plan["anchor"] and capture["end"] == plan["end"]
            and capture["genesis_momentum"] == plan["anchor"]["hash"]
            and capture["image_id"] == observation["image_id"]
            and capture.get("compose_plan_sha256") == observation["compose_plan_sha256"]
            and capture.get("observation_sha256") == observation["sha256"],
            "Capture plan differs from the selected candidate observation or archive")
    pages = capture["pages"]
    require(isinstance(pages, list) and len(pages) == len(plan["pages"]),
            "Capture plan does not cover every archive page")
    for page in pages:
        check_keys(page, {"anchor", "end", "request_id", "request", "request_sha256"})
        check_number(page["request_id"])
    return capture


def candidate_capture_pages(plan):
    references = plan["candidate_capture_plans"]
    check_keys(references, {"primary", "corroborating"})
    require(plan["anchor"]["height"] == 1 and all(key in plan for key in
            ("genesis_producers", "candidate_observation", "required_corroborating_source")),
            "Candidate capture plans require a genesis anchor, observation and selected second source")
    observation = plan["candidate_observation"]
    check_keys(observation, {"path", "sha256", "image_id", "compose_plan_sha256"})
    check_hash(observation["compose_plan_sha256"])
    read_pinned({"path": observation["path"], "sha256": observation["sha256"]}, MAX_OBSERVATION_BYTES)
    primary = read_candidate_capture_plan(references["primary"], plan, observation, plan["source_id"])
    peer = read_candidate_capture_plan(references["corroborating"], plan, observation,
                                       plan["required_corroborating_source"])
    require(primary["role"] != peer["role"], "Candidate plans require distinct roles")
    ids = {page["request_id"] for capture in (primary, peer) for page in capture["pages"]}
    require(len(ids) == 2 * len(plan["pages"]), "Candidate archive request IDs must be distinct")
    return list(zip(primary["pages"], peer["pages"]))


def check_candidate_exchanges(page, plans):
    for exchange, selected in zip((page, page["corroborating_exchange"]), plans):
        require(selected["anchor"] == page["history"]["anchor"] and selected["end"] == page["end"]
                and selected["request_id"] == exchange["request_id"]
                and selected["request_sha256"] == exchange["exchange_sha256"]["request"]
                and isinstance(selected["request"], str)
                and hashlib.sha256(selected["request"].encode("ascii")).hexdigest() == selected["request_sha256"],
                "Retained exchange differs from its candidate capture plan")


def is_ptlc_receive(row, send_hash):
    return (row.get("address") == PTLC_CONTRACT and type(row.get("blockType")) is int
            and row["blockType"] == 5 and row.get("fromBlockHash") == send_hash)


def select_ptlc_receive(page, send_hash):
    check_keys(page, {"previous_hash", "end_hash", "request", "reply"})
    check_hash(send_hash)
    request = read_pinned(page["request"], MAX_REQUEST_BYTES)
    selection = checked_ptlc_account_page(request, page["previous_hash"], page["end_hash"])
    reply = read_pinned(page["reply"], MAX_PTLC_ACCOUNT_REPLY_BYTES)
    rows = checked_ptlc_account_reply(reply, selection, page["previous_hash"], page["end_hash"])
    matches = [row["hash"] for row in rows if is_ptlc_receive(row, send_hash)]
    require(len(matches) == 1, "PTLC page requires exactly one receive for the selected send")
    require(matches[0] != send_hash, "Account send and contract receive require distinct blocks")
    return selection[0], matches[0]


def read_account_exchange(exchange, *, linked_send=None):
    check_keys(exchange, {"block_hash", "request", "reply"})
    check_hash(exchange["block_hash"])
    request = read_pinned(exchange["request"], MAX_REQUEST_BYTES)
    request_id, requested_block = checked_account_request(request)
    require(requested_block == exchange["block_hash"], "Account request differs from the selected block")
    reply = read_pinned(exchange["reply"], MAX_REPLY_BYTES)
    result = checked_result(reply, request_id)
    require(result.get("hash") == requested_block, "Account reply differs from the selected block")
    if linked_send is not None:
        require(is_ptlc_receive(result, linked_send), "Account reply does not link the selected PTLC receive and send")
    return {"block_hash": requested_block, "request": exchange["request"]["path"],
            "reply": exchange["reply"]["path"], "reply_sha256": exchange["reply"]["sha256"]}


def read_selected_ptlc_receive(page, exchange, send_hash):
    _, selected = select_ptlc_receive(page, send_hash)
    require(exchange["block_hash"] == selected, "By-hash receive differs from the selected PTLC page block")
    return read_account_exchange(exchange, linked_send=send_hash)


def prepare_account_exchanges(exchanges):
    check_keys(exchanges, {"send"}, SHORT_FUNDING_FIELDS | {
        "contract_receive", "contract_receive_page", "bind_short_handoff", "capture_receipts",
    })
    require(type(exchanges.get("bind_short_handoff", False)) is bool, "Invalid short handoff binding option")
    if SHORT_FUNDING_FIELDS.intersection(exchanges):
        require(SHORT_FUNDING_FIELDS <= exchanges.keys(), "Short funding requires the Create, receive and discovery page")
        require(exchanges.get("bind_short_handoff") and "capture_receipts" in exchanges,
                "Short funding requires handoff binding and account capture receipts")
    send = read_account_exchange(exchanges["send"])
    if "contract_receive_page" in exchanges:
        require("contract_receive" in exchanges, "A PTLC receive page requires a by-hash receive exchange")
        send["contract_receive"] = read_selected_ptlc_receive(
            exchanges["contract_receive_page"], exchanges["contract_receive"], send["block_hash"],
        )
    elif "contract_receive" in exchanges:
        receive = read_account_exchange(exchanges["contract_receive"])
        require(receive["block_hash"] != send["block_hash"], "Account send and contract receive require distinct blocks")
        send["contract_receive"] = receive
    return send


def check_account_capture_receipts(plan, exchanges):
    require("candidate_capture_plans" in plan, "Account capture receipts require the paired archive capture plans")
    references = exchanges["capture_receipts"]
    selected = (SHORT_FUNDING_FIELDS | {"send", "contract_receive", "contract_receive_page"}).intersection(exchanges)
    check_keys(references, selected)
    context = {"schema": ACCOUNT_CAPTURE_RECEIPT_SCHEMA, "action_permission": "none",
               "archive_plan_sha256": plan["candidate_capture_plans"]["primary"]["sha256"],
               "source_id": plan["source_id"], "archive_end": plan["end"]}
    for name, reference in references.items():
        raw = read_pinned(reference, MAX_REQUEST_BYTES)
        receipt = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        expected = {**context, "exchange_sha256": {stream: exchanges[name][stream]["sha256"]
                                                   for stream in ("request", "reply")}}
        require(receipt == expected and type(receipt["archive_end"]["height"]) is int,
                "Account capture receipt differs from the primary archive plan or original exchange")
    verified = {"plan": plan["candidate_capture_plans"]["primary"], "send": references["send"]}
    if "contract_receive" in references:
        verified["contract_receive"] = references["contract_receive"]
    if "short_create" in references:
        verified["short_funding"] = {"create": references["short_create"], "receive": references["short_create_receive"]}
    return verified


def bind_short_handoff(review, exchanges, send_hash):
    receive = exchanges.get("contract_receive")
    if receive is not None:
        require("contract_receive_page" in exchanges, "Short handoff binding requires a PTLC receive page for a receive")
    handoff = review.get("short_handoff")
    require(isinstance(handoff, dict), "Short handoff binding requires a short handoff input")
    linked = {"expected_short_block_hash": send_hash, "unlock_receive": receive}
    if "short_create" in exchanges:
        create = read_account_exchange(exchanges["short_create"])
        create_receive = read_selected_ptlc_receive(
            exchanges["short_create_receive_page"], exchanges["short_create_receive"], create["block_hash"],
        )
        block_hashes = {send_hash}
        if receive is not None:
            block_hashes.add(receive["block_hash"])
        require(not block_hashes.intersection((create["block_hash"], create_receive["block_hash"])),
                "Short funding and Unlock require distinct account blocks")
        linked.update(create=exchanges["short_create"], create_receive=exchanges["short_create_receive"])
    require(all(handoff.get(key) in (None, value) for key, value in linked.items()),
            "Short handoff input differs from the selected PTLC receive or send")
    review["short_handoff"] = {**handoff, **linked}


def prepare(plan):
    check_keys(plan, {"schema", "chain_id", "source_id", "anchor", "earlier", "end", "pages", "headers"}, PLAN_OPTIONS)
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
    if not plan["headers"] and not any(
        key in plan for key in (REVIEW_FIELDS - {"genesis_producers"}) | {"account_exchanges"}
    ):
        require("genesis_producers" in plan and plan["anchor"]["height"] == 1
                and plan["earlier"] == plan["anchor"], "Header-free review requires a pinned genesis prefix")
    pages = plan["pages"]
    require(isinstance(pages, list) and 1 <= len(pages) <= MAX_ARCHIVE_PAGES,
            "Archive page count exceeds the plan bound")
    if "genesis_producers" in plan:
        read_pinned(plan["genesis_producers"], MAX_GENESIS_BYTES)

    bindings = candidate_capture_pages(plan) if "candidate_capture_plans" in plan else None
    checked = []
    boundary = plan["anchor"]
    for index, reference in enumerate(pages):
        page = check_manifest(reference, plan, boundary)
        if bindings is not None:
            check_candidate_exchanges(page, bindings[index])
        checked.append(page)
        boundary = page["end"]
    require(boundary == plan["end"], "Archive pages do not cover the selected end")
    first = checked[0]
    review = {**first, **{key: plan[key] for key in {"headers", "earlier", "end"}.union(REVIEW_OPTIONS) if key in plan}}
    if "account_exchanges" in plan:
        require("signed_account_send" not in plan, "Select one input for the signed account send")
        exchanges = plan["account_exchanges"]
        account = prepare_account_exchanges(exchanges)
        if "capture_receipts" in exchanges:
            review["account_capture_binding"] = check_account_capture_receipts(plan, exchanges)
        review["signed_account_send"] = account
        if exchanges.get("bind_short_handoff", False):
            bind_short_handoff(review, exchanges, account["block_hash"])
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
