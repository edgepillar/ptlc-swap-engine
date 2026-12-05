#!/usr/bin/env python3
"""Read a staged candidate and prepare bounded, exact historical page requests."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from capture_candidate_page import capture_source_id, verify_capture_source
from capture_page import MAX_MOMENTUMS, MAX_U64, checked_request
from observe_candidate import STAGED, read_staged
from plan_candidate import CANDIDATE
from prepare_archive_review import MAX_ARCHIVE_PAGES, check_momentum
from prepare_genesis import QUALIFICATION, read_record
from runner import Docker, ROLES, Refused, require
from stage_candidate import PREFLIGHT, read_plan


def plan_pages(read_hash, anchor, end, first_request_id):
    check_momentum(anchor)
    check_momentum(end)
    start_height = anchor["height"]
    end_height = end["height"]
    require(0 < end_height - start_height <= MAX_ARCHIVE_PAGES * MAX_MOMENTUMS,
            "Archive interval exceeds the capture plan bound")
    heights = [*range(start_height, end_height, MAX_MOMENTUMS), end_height]
    require(type(first_request_id) is int and 1 <= first_request_id
            and first_request_id + len(heights) - 2 <= MAX_U64 - 2,
            "Archive request IDs exceed the capture plan bound")

    selected = {start_height: anchor["hash"], end_height: end["hash"]}
    for height, expected in selected.items():
        require(read_hash(height) == expected, "Selected archive endpoint differs from the candidate")
    for height in heights[1:-1]:
        selected[height] = read_hash(height)
        check_momentum({"height": height, "hash": selected[height]})
    for height in heights:
        require(read_hash(height) == selected[height], "Archive boundary changed during sampling")

    pages = []
    for index, (before, after) in enumerate(zip(heights, heights[1:])):
        request_id = first_request_id + index
        request = json.dumps({"jsonrpc": "2.0", "id": request_id, "method": "ledger.getMomentumsByHeight",
                              "params": [before + 1, after - before]}, sort_keys=True, separators=(",", ":"))
        exact = request.encode("ascii")
        checked_request(exact)
        pages.append({"anchor": {"height": before, "hash": selected[before]},
                      "end": {"height": after, "hash": selected[after]}, "request_id": request_id,
                      "request": request, "request_sha256": hashlib.sha256(exact).hexdigest()})
    return pages


def plan_candidate(docker, plan, image, genesis, staged, expected_config, role, anchor, end, first_request_id):
    target = verify_capture_source(docker, plan, image, genesis, staged, expected_config, role)
    token = capture_source_id(plan, target)
    pages = plan_pages(lambda height: docker.momentum_hash(target, height), anchor, end, first_request_id)
    return {"schema": "ptlc-rc3-archive-capture-plan-v1", "scope": "local_candidate_boundary_samples",
            "source_id": token, "role": role, "chain_id": plan["candidate_chain_id"],
            "genesis_momentum": plan["genesis_momentum"], "image_id": plan["image_id"],
            "anchor": anchor, "end": end, "pages": pages, "action_permission": "none"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--staged", required=True, type=Path)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--role", required=True, choices=ROLES)
    parser.add_argument("--anchor-height", required=True, type=int)
    parser.add_argument("--anchor-hash", required=True)
    parser.add_argument("--end-height", required=True, type=int)
    parser.add_argument("--end-hash", required=True)
    parser.add_argument("--first-request-id", required=True, type=int)
    args = parser.parse_args()
    try:
        preflight = read_record(PREFLIGHT)
        plan = read_plan(args.plan, preflight)
        staged = read_staged(args.staged, read_record(STAGED), plan)
        docker = Docker(plan["project"], args.socket, transport="libp2p", plan=plan["compose_model"])
        anchor = {"height": args.anchor_height, "hash": args.anchor_hash}
        end = {"height": args.end_height, "hash": args.end_hash}
        result = plan_candidate(docker, plan, read_record(CANDIDATE), read_record(QUALIFICATION), staged,
                                preflight["expected_role_config_sha256"], args.role, anchor, end, args.first_request_id)
    except (Refused, TypeError, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Archive capture plan unavailable") + "\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
