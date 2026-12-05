#!/usr/bin/env python3
"""Capture one exact history reply from a staged PTLC candidate container."""

import argparse
import subprocess
import sys
from pathlib import Path

from capture_page import (MAX_REQUEST_BYTES, capture_account_reply, capture_momentum_reply,
                          checked_account_selection, checked_request)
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
            *, account_anchor_height=None, end_hash=None):
    require(SHA256.fullmatch(anchor_hash) and anchor_hash != "0" * 64, "Invalid candidate archive anchor")
    if account_anchor_height is not None:
        require(end_hash is None, "An account-by-hash capture has no page end")
        selection = checked_account_selection(account_anchor_height, request)
        target = verify_capture_source(docker, plan, image, genesis, staged, expected_config, role)
        return capture_account_reply(docker, target, account_anchor_height, anchor_hash, request, selection)

    selection = checked_request(request)
    target = verify_capture_source(docker, plan, image, genesis, staged, expected_config, role)
    return capture_momentum_reply(docker, target, anchor_hash, request, selection, end_hash)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--staged", required=True, type=Path)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--role", required=True, choices=ROLES)
    parser.add_argument("--anchor-hash", required=True)
    parser.add_argument("--end-hash", help="Pin the last momentum of a page to a separately selected hash")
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
                      account_anchor_height=args.account_anchor_height, end_hash=args.end_hash)
    except (Refused, TypeError, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Candidate archive capture unavailable") + "\n")
    sys.stdout.buffer.write(raw)


if __name__ == "__main__":
    main()
