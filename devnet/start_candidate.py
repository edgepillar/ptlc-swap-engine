#!/usr/bin/env python3
"""Plan or run the separately authorized startup of the staged PTLC candidate."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

from observe_candidate import STAGED, read_staged, verified_staged_roles, verify_role_config
from plan_candidate import CANDIDATE
from prepare_genesis import QUALIFICATION, read_record
from runner import Docker, ROLES, SEQUENTIAL_GROUPS, SHA256, Refused, require
from stage_candidate import PREFLIGHT, never_started, read_plan


def start_batches(containers, expected_config):
    require(expected_config.keys() == ROLES.keys()
            and all(SHA256.fullmatch(digest) for digest in expected_config.values()),
            "Candidate role configuration pins differ")
    require(all(never_started(container) for container in containers.values()),
            "Candidate startup requires all original roles in the created state")
    return tuple(tuple(containers[role]["Id"] for role in group) for group in SEQUENTIAL_GROUPS)


def start_candidate(docker, plan, image, genesis, staged, expected_config):
    active = ()
    checkpoint = None
    heights = {}
    containers = verified_staged_roles(docker, plan, image, genesis, staged)
    batches = start_batches(containers, expected_config)
    targets = {role: container["Id"] for role, container in containers.items()}
    for group, ids in zip(SEQUENTIAL_GROUPS, batches):
        containers = verified_staged_roles(docker, plan, image, genesis, staged)
        for role, container in containers.items():
            if role in active:
                state = container["State"]
                require(state["Running"] is True and state["Status"] == "running",
                        "A previously started candidate role is unavailable")
            else:
                require(never_started(container), "An unstarted candidate role changed state")

        if checkpoint is not None:
            require(all(docker.momentum_hash(targets[role], checkpoint["height"]) == checkpoint["hash"]
                        for role in active), "Selected pillar momentum changed before the next group")

        result = docker.call("container", "start", *ids, timeout=30).decode("ascii").splitlines()
        require(result == list(ids), "Docker started container identities differ")
        print(json.dumps({"started_roles": list(group)}), file=sys.stderr, flush=True)
        docker.wait_for_genesis(ids, plan["genesis_momentum"])
        for role in group:
            verify_role_config(docker, targets[role], expected_config[role])
        active = (*active, *group)
        checkpoint, heights = docker.wait_for_shared_momentum(tuple(targets[role] for role in active),
                                                              selected=checkpoint)

    return {"runtime": "POST_GENESIS_AGREEMENT", "common_momentum": checkpoint,
            "frontier_heights": {role: heights[targets[role]] for role in active}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("plan", "start"))
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--staged", required=True, type=Path)
    parser.add_argument("--socket", required=True, type=Path)
    args = parser.parse_args()
    try:
        preflight = read_record(PREFLIGHT)
        plan = read_plan(args.plan, preflight)
        staged = read_staged(args.staged, read_record(STAGED), plan)
        image, genesis = read_record(CANDIDATE), read_record(QUALIFICATION)
        docker = Docker(plan["project"], args.socket, transport="libp2p", plan=plan["compose_model"])
        expected = preflight["expected_role_config_sha256"]
        report = {"schema": "ptlc-rc3-candidate-startup-v1", "image_id": plan["image_id"],
                  "genesis_momentum": plan["genesis_momentum"], "compose_plan_sha256": plan["compose_plan_sha256"],
                  "startup_order": SEQUENTIAL_GROUPS, "action_permission": "none"}
        if args.mode == "plan":
            containers = verified_staged_roles(docker, plan, image, genesis, staged)
            start_batches(containers, expected)
            report["runtime"] = "NOT_STARTED"
        else:
            report.update(start_candidate(docker, plan, image, genesis, staged, expected))
    except (Refused, TypeError, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Candidate startup unavailable") + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
