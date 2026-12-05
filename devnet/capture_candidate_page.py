#!/usr/bin/env python3
"""Capture one exact history reply from a staged PTLC candidate container."""

import argparse
import subprocess
import sys
from pathlib import Path

from capture_page import (
    MAX_REQUEST_BYTES, capture_account_reply, check_page, checked_account_selection, checked_request,
)
from observe_candidate import STAGED, read_staged, verified_staged_roles, verify_role_config
from plan_candidate import CANDIDATE
from prepare_genesis import QUALIFICATION, read_record
from runner import Docker, ROLES, SHA256, Refused, require
from stage_candidate import PREFLIGHT, read_plan


def verify_capture_source(docker, plan, image, genesis, staged, expected_config, role):
    known = verified_staged_roles(docker, plan, image, genesis, staged)
    container = known[role]
    state = container["State"]
    require(state["Status"] == "running" and state["Running"] is True,
            "Selected candidate role is not running")
    target = container["Id"]
    verify_role_config(docker, target, expected_config[role])
    require(docker.momentum_hash(target, 1) == plan["genesis_momentum"], "Running candidate genesis differs")
    return target


def capture(docker, plan, image, genesis, staged, expected_config, role, anchor_hash, request,
            *, account_anchor_height=None):
    require(SHA256.fullmatch(anchor_hash) and anchor_hash != "0" * 64, "Invalid candidate archive anchor")
    if account_anchor_height is not None:
        selection = checked_account_selection(account_anchor_height, request)
        target = verify_capture_source(docker, plan, image, genesis, staged, expected_config, role)
        return capture_account_reply(docker, target, account_anchor_height, anchor_hash, request, selection)

    request_id, start, count = checked_request(request)
    target = verify_capture_source(docker, plan, image, genesis, staged, expected_config, role)
    require(docker.momentum_hash(target, start - 1) == anchor_hash, "Candidate historical anchor differs")
    raw = docker.rpc_bytes(target, request.decode("ascii"))
    check_page(raw, request_id, start, count, anchor_hash)
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--staged", required=True, type=Path)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--role", required=True, choices=ROLES)
    parser.add_argument("--anchor-hash", required=True)
    parser.add_argument("--account-anchor-height", type=int,
                        help="Select account-by-hash capture and pin the archive anchor height")
    parser.add_argument("--request", required=True, type=Path)
    args = parser.parse_args()
    try:
        preflight = read_record(PREFLIGHT)
        plan = read_plan(args.plan, preflight)
        staged = read_staged(args.staged, read_record(STAGED), plan)
        with args.request.open("rb") as stream:
            request = stream.read(MAX_REQUEST_BYTES + 1)
        docker = Docker(plan["project"], args.socket, transport="libp2p", plan=plan["compose_model"])
        raw = capture(docker, plan, read_record(CANDIDATE), read_record(QUALIFICATION),
                      staged, preflight["expected_role_config_sha256"], args.role, args.anchor_hash, request,
                      account_anchor_height=args.account_anchor_height)
    except (Refused, TypeError, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Candidate archive capture unavailable") + "\n")
    sys.stdout.buffer.write(raw)


if __name__ == "__main__":
    main()
