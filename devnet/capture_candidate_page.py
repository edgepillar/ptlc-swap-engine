#!/usr/bin/env python3
"""Capture one exact history reply from a staged PTLC candidate container."""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from capture_page import (MAX_REQUEST_BYTES, capture_account_reply, capture_momentum_reply,
                          capture_ptlc_account_page, check_account_anchor_height,
                          checked_account_selection, checked_ptlc_account_page, checked_request, unique_object)
from observe_candidate import STAGED, read_staged, verified_staged_roles, verify_role_config
from plan_candidate import CANDIDATE
from prepare_archive_review import (ACCOUNT_CAPTURE_RECEIPT_SCHEMA, MAX_ARCHIVE_PAGES, MAX_CONFIG_BYTES,
                                    check_hash, check_momentum, read_pinned)
from prepare_genesis import QUALIFICATION, read_record
from runner import Docker, ROLES, SHA256, Refused, require
from stage_candidate import PREFLIGHT, read_plan


def verify_capture_source(docker, plan, image, genesis, staged, expected_config, role, *, source_id=None):
    known = verified_staged_roles(docker, plan, image, genesis, staged)
    container = known[role]
    state = container["State"]
    require(state["Status"] == "running" and state["Running"] is True,
            "Selected candidate role is not running")
    target = container["Id"]
    if source_id is not None:
        require(capture_source_id(plan, target) == source_id, "Archive capture source differs")
    verify_role_config(docker, target, expected_config[role])
    require(docker.momentum_hash(target, 1) == plan["genesis_momentum"], "Running candidate genesis differs")
    return target


def capture_source_id(plan, target):
    return hashlib.sha256(b"Zenon/PTLC/RC3/archive-source/v1\0" + bytes.fromhex(plan["compose_plan_sha256"])
                          + bytes.fromhex(target)).hexdigest()


def selected_capture_page(sampled, page_number):
    require(sampled["schema"] == "ptlc-rc3-archive-capture-plan-v1"
            and sampled["action_permission"] == "none", "Invalid archive capture plan")
    pages = sampled["pages"]
    require(isinstance(pages, list) and len(pages) <= MAX_ARCHIVE_PAGES
            and type(page_number) is int and 1 <= page_number <= len(pages), "Archive capture page is unavailable")
    page = pages[page_number - 1]
    anchor, end = page["anchor"], page["end"]
    check_momentum(anchor)
    check_momentum(end)
    request = page["request"].encode("ascii")
    selection = checked_request(request)
    require(type(page["request_id"]) is int
            and selection == (page["request_id"], anchor["height"] + 1, end["height"] - anchor["height"])
            and hashlib.sha256(request).hexdigest() == page["request_sha256"],
            "Archive capture request differs from the selected page")
    return anchor, end, request, selection


def check_capture_plan_candidate(plan, role, sampled):
    require(sampled["scope"] == "local_candidate_boundary_samples"
            and sampled["role"] == role and sampled["chain_id"] == plan["candidate_chain_id"]
            and sampled["image_id"] == plan["image_id"] and sampled["genesis_momentum"] == plan["genesis_momentum"],
            "Archive capture plan differs from the selected candidate")


def capture_planned_page(docker, plan, image, genesis, staged, expected_config, role, sampled, page_number):
    check_capture_plan_candidate(plan, role, sampled)
    anchor, end, request, selection = selected_capture_page(sampled, page_number)
    target = verify_capture_source(docker, plan, image, genesis, staged, expected_config, role)
    require(capture_source_id(plan, target) == sampled["source_id"], "Archive capture source differs")
    return capture_momentum_reply(docker, target, anchor["hash"], request, selection, end["hash"])


def capture(docker, plan, image, genesis, staged, expected_config, role, anchor_hash, request,
            *, account_anchor_height=None, account_previous_hash=None, end_hash=None, account_archive_plan=None):
    require(SHA256.fullmatch(anchor_hash) and anchor_hash != "0" * 64, "Invalid candidate archive anchor")
    source_id = None
    if account_archive_plan is not None:
        check_account_anchor_height(account_anchor_height)
        check_capture_plan_candidate(plan, role, account_archive_plan)
        require(account_archive_plan["schema"] == "ptlc-rc3-archive-capture-plan-v1"
                and account_archive_plan["action_permission"] == "none"
                and account_archive_plan.get("compose_plan_sha256") == plan["compose_plan_sha256"]
                and account_archive_plan.get("observation_sha256") is not None,
                "Account capture requires an observation-derived archive plan")
        check_hash(account_archive_plan["observation_sha256"])
        check_momentum(account_archive_plan["end"])
        require(account_archive_plan["end"] == {"height": account_anchor_height, "hash": anchor_hash},
                "Account capture anchor differs from the selected archive end")
        source_id = account_archive_plan["source_id"]
        check_hash(source_id)
    if account_previous_hash is not None:
        check_account_anchor_height(account_anchor_height)
        selection = checked_ptlc_account_page(request, account_previous_hash, end_hash)
        target = verify_capture_source(docker, plan, image, genesis, staged, expected_config, role,
                                       source_id=source_id)
        return capture_ptlc_account_page(docker, target, account_anchor_height, anchor_hash, request,
                                         selection, account_previous_hash, end_hash)
    if account_anchor_height is not None:
        require(end_hash is None, "An account-by-hash capture has no page end")
        selection = checked_account_selection(account_anchor_height, request)
        target = verify_capture_source(docker, plan, image, genesis, staged, expected_config, role,
                                       source_id=source_id)
        return capture_account_reply(docker, target, account_anchor_height, anchor_hash, request, selection)

    selection = checked_request(request)
    target = verify_capture_source(docker, plan, image, genesis, staged, expected_config, role)
    return capture_momentum_reply(docker, target, anchor_hash, request, selection, end_hash)


def account_capture_receipt(sampled, plan_digest, request, reply):
    return {"schema": ACCOUNT_CAPTURE_RECEIPT_SCHEMA, "action_permission": "none",
            "archive_plan_sha256": plan_digest, "source_id": sampled["source_id"], "archive_end": sampled["end"],
            "exchange_sha256": {"request": hashlib.sha256(request).hexdigest(),
                                "reply": hashlib.sha256(reply).hexdigest()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--staged", required=True, type=Path)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--role", required=True, choices=ROLES)
    parser.add_argument("--anchor-hash")
    parser.add_argument("--end-hash", help="Pin the last momentum or PTLC account block of a page")
    parser.add_argument("--account-anchor-height", type=int,
                        help="Select account capture and pin the archive anchor height")
    parser.add_argument("--account-previous-hash", help="Select a PTLC account page and pin the first block predecessor")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--request", type=Path)
    source.add_argument("--capture-plan", type=Path)
    parser.add_argument("--capture-plan-sha256")
    parser.add_argument("--account-archive-plan", type=Path,
                        help="Bind a direct account read to an observation-derived archive plan and end")
    parser.add_argument("--account-archive-plan-sha256")
    parser.add_argument("--emit-account-receipt", action="store_true",
                        help="Write the plan and original exchange digests to stderr on success")
    parser.add_argument("--page", type=int, help="Select a one-based page number from the capture plan")
    args = parser.parse_args()
    receipt = None
    try:
        require(not args.emit_account_receipt or args.account_archive_plan is not None,
                "An account capture receipt requires the observation-derived archive plan")
        preflight = read_record(PREFLIGHT)
        plan = read_plan(args.plan, preflight)
        staged = read_staged(args.staged, read_record(STAGED), plan)
        docker = Docker(plan["project"], args.socket, transport="libp2p", plan=plan["compose_model"])
        image, genesis = read_record(CANDIDATE), read_record(QUALIFICATION)
        expected = preflight["expected_role_config_sha256"]
        if args.capture_plan is not None:
            require(args.capture_plan_sha256 is not None and args.page is not None
                    and args.anchor_hash is None and args.end_hash is None and args.account_anchor_height is None
                    and args.account_previous_hash is None and args.account_archive_plan is None
                    and args.account_archive_plan_sha256 is None,
                    "A planned capture requires the plan digest and page number")
            original = read_pinned({"path": args.capture_plan, "sha256": args.capture_plan_sha256}, MAX_CONFIG_BYTES)
            sampled = json.loads(original.decode("utf-8"), object_pairs_hook=unique_object)
            raw = capture_planned_page(docker, plan, image, genesis, staged, expected, args.role, sampled, args.page)
        else:
            require(args.anchor_hash is not None and args.capture_plan_sha256 is None and args.page is None,
                    "A direct capture requires the anchor hash")
            require((args.account_archive_plan is None) == (args.account_archive_plan_sha256 is None),
                    "Provide both the account archive plan and its digest")
            account_archive_plan = None
            if args.account_archive_plan is not None:
                original = read_pinned({"path": args.account_archive_plan, "sha256": args.account_archive_plan_sha256},
                                       MAX_CONFIG_BYTES)
                account_archive_plan = json.loads(original.decode("utf-8"), object_pairs_hook=unique_object)
                require(isinstance(account_archive_plan, dict), "Invalid account archive plan")
            with args.request.open("rb") as stream:
                request = stream.read(MAX_REQUEST_BYTES + 1)
            raw = capture(docker, plan, image, genesis, staged, expected, args.role, args.anchor_hash, request,
                          account_anchor_height=args.account_anchor_height,
                          account_previous_hash=args.account_previous_hash, end_hash=args.end_hash,
                          account_archive_plan=account_archive_plan)
            if args.emit_account_receipt:
                receipt = account_capture_receipt(account_archive_plan, args.account_archive_plan_sha256, request, raw)
    except (Refused, TypeError, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Candidate archive capture unavailable") + "\n")
    sys.stdout.buffer.write(raw)
    if receipt is not None:
        sys.stdout.buffer.flush()
        print(json.dumps(receipt, sort_keys=True, separators=(",", ":")), file=sys.stderr)


if __name__ == "__main__":
    main()
