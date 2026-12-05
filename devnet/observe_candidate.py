#!/usr/bin/env python3
"""Read the state of the exact staged PTLC candidate project."""

import argparse
import json
import subprocess
from pathlib import Path

from import_image import open_pinned
from plan_candidate import CANDIDATE
from prepare_genesis import QUALIFICATION, read_record
from runner import Docker, LIBP2P_CONFIG, ROLES, Refused, require, shared_ptlc_state
from stage_candidate import PREFLIGHT, candidate_resources, never_started, read_plan, verify_container_settings


STAGED = QUALIFICATION.with_name("rc3-staged-local-ptlc-candidate.json")


def read_staged(path, record, plan):
    command = record["verified_staged_state"]
    output = command["stdout"]
    require(command["actual_exit"] == 0 and command["output_complete"] is True
            and output["sha256"] == record["verified_role_identity_receipt_sha256"]
            and 0 < output["bytes"] <= 128 * 1024, "Candidate staging receipt differs")
    with open_pinned(path, output["bytes"], output["sha256"]) as stream:
        staged = json.loads(stream.read(output["bytes"]))
    keys = ("project", "subnet", "image_id", "candidate_chain_id", "genesis_momentum", "compose_plan_sha256")
    require(staged["schema"] == "ptlc-rc3-staged-candidate-v1"
            and all(staged[key] == plan[key] for key in keys)
            and staged["runtime"] == "NOT_RUN" and staged["action_permission"] == "none"
            and staged["roles"].keys() == ROLES.keys(), "Staged identities do not match the candidate plan")
    return staged


def verified_staged_roles(docker, plan, image, genesis, staged):
    network_id, containers = candidate_resources(docker, plan, image, genesis)
    require(network_id == staged["network_id"], "Candidate network identity changed after staging")
    network_name = docker.project + "_devnet"
    for role, container in containers.items():
        require(container["Id"] == staged["roles"][role]["container_id"], "Candidate role identity changed after staging")
        verify_container_settings(container, docker.project, role, network_name,
                                  plan["compose_model"]["services"][role], plan["image_id"])
    return containers


def verify_role_config(docker, target, expected):
    config = docker.exec_read(target, "/usr/bin/busybox", "sha256sum", LIBP2P_CONFIG).decode("ascii").split()
    require(config == [expected, LIBP2P_CONFIG], "Running candidate role configuration differs")


def observe_candidate(docker, plan, image, genesis, staged, expected_config):
    containers = verified_staged_roles(docker, plan, image, genesis, staged)
    states = {role: container["State"]["Status"] for role, container in containers.items()}
    report = {"schema": "ptlc-rc3-candidate-observation-v1", "roles": states,
              "image_id": plan["image_id"], "chain_id": plan["candidate_chain_id"],
              "genesis_momentum": plan["genesis_momentum"],
              "compose_plan_sha256": plan["compose_plan_sha256"], "action_permission": "none"}
    if all(never_started(container) for container in containers.values()):
        return {**report, "runtime": "NOT_STARTED"}
    if not all(container["State"]["Running"] is True and states[role] == "running"
               for role, container in containers.items()):
        return {**report, "runtime": "INCOMPLETE", "reason": "not_all_roles_running"}

    targets = {role: container["Id"] for role, container in containers.items()}
    for role, target in targets.items():
        verify_role_config(docker, target, expected_config[role])
        require(docker.momentum_hash(target, 1) == plan["genesis_momentum"], "Running candidate genesis differs")
    samples = {role: docker.observe_ptlc_state(target) for role, target in targets.items()}
    return {**report, "runtime": "READ_ONLY_OBSERVED", "reported_ptlc_spork": samples,
            "shared_reported_ptlc_spork": shared_ptlc_state(samples)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--staged", required=True, type=Path)
    parser.add_argument("--socket", required=True, type=Path)
    args = parser.parse_args()
    try:
        preflight = read_record(PREFLIGHT)
        plan = read_plan(args.plan, preflight)
        staged = read_staged(args.staged, read_record(STAGED), plan)
        docker = Docker(plan["project"], args.socket, transport="libp2p", plan=plan["compose_model"])
        observed = observe_candidate(docker, plan, read_record(CANDIDATE), read_record(QUALIFICATION),
                                     staged, preflight["expected_role_config_sha256"])
    except (Refused, TypeError, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Candidate observation unavailable") + "\n")
    print(json.dumps(observed, sort_keys=True))


if __name__ == "__main__":
    main()
