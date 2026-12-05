#!/usr/bin/env python3
"""Create or inspect the qualified PTLC project before any node starts."""

import argparse
import json
import os
import subprocess
from pathlib import Path

from import_image import open_pinned
from plan_candidate import CANDIDATE, MEMORY_LIMIT_BYTES, candidate_plan, verify_image
from prepare_genesis import QUALIFICATION, read_record
from runner import Docker, PROJECT, ROLES, SHA256, Refused, require


PREFLIGHT = QUALIFICATION.with_name("rc3-candidate-compose-preflight.json")
PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"
GENESIS_DATA = "/root/.znn"
TMPFS = "rw,nosuid,size=256m"


def read_plan(path, preflight):
    receipt = preflight["compose_preflight"]
    stdout = receipt["stdout"]
    require(receipt["actual_exit"] == 0 and receipt["output_complete"] is True
            and preflight["compose_report_sha256"] == stdout["sha256"]
            and 0 < stdout["bytes"] <= 128 * 1024, "Candidate preflight receipt differs")
    with open_pinned(path, stdout["bytes"], stdout["sha256"]) as stream:
        plan = json.loads(stream.read(stdout["bytes"]))
    require(plan["schema"] == preflight["schema"] and PROJECT.fullmatch(plan["project"])
            and plan["compose_plan_sha256"] == preflight["compose_plan_sha256"]
            and plan["image_id"] == preflight["image_id"] and plan["subnet"] == preflight["subnet"]
            and plan["runtime"] == "NOT_RUN" and plan["action_permission"] == "none",
            "Retained candidate plan differs from preflight")
    return plan


def create_staged(docker, plan, image, genesis):
    require(candidate_plan(docker, image, genesis) == plan, "Current candidate preflight differs")
    argv = [*docker.command, "compose", "--env-file", os.devnull, "--project-name", docker.project,
            "--file", "-", "create", "--no-build", "--no-recreate", "--pull", "never"]
    payload = json.dumps(plan["compose_model"]).encode("ascii")
    return subprocess.run(argv, input=payload, env=docker.environment, timeout=55).returncode


def never_started(container):
    state = container["State"]
    return (state["Status"] == "created" and state["Running"] is False
            and state["StartedAt"] == "0001-01-01T00:00:00Z")


def verify_container_settings(container, project, service, network, planned, image_id):
    host = container["HostConfig"]
    config = container["Config"]
    labels = config["Labels"]
    require(container["Image"] == image_id and labels[PROJECT_LABEL] == project
            and labels[SERVICE_LABEL] == service, "Candidate container identity differs")
    entrypoint = [arg.replace("$$", "$") for arg in planned["entrypoint"]]
    require(config["Entrypoint"] == entrypoint and f"ZNND_ROLE={service}" in config["Env"]
            and not host["PortBindings"] and not host["PublishAllPorts"] and not host["Privileged"]
            and not host["Binds"] and host["Tmpfs"] == {GENESIS_DATA: TMPFS}
            and host["RestartPolicy"]["Name"] == "no"
            and all(mount["Type"] == "tmpfs" and mount["Destination"] == GENESIS_DATA
                    for mount in container["Mounts"])
            and host["Memory"] == MEMORY_LIMIT_BYTES
            and host["SecurityOpt"] == planned["security_opt"] and host["NetworkMode"] == network,
            "Candidate container settings differ")
    endpoints = container["NetworkSettings"]["Networks"]
    require(set(endpoints) == {network}
            and endpoints[network]["IPAMConfig"]["IPv4Address"] == planned["networks"]["devnet"]["ipv4_address"],
            "Candidate network assignment differs")


def verify_container(container, project, service, network, planned, image_id):
    require(never_started(container), "Candidate container has started")
    verify_container_settings(container, project, service, network, planned, image_id)


def candidate_resources(docker, plan, image, genesis):
    verify_image(docker, image, genesis)
    label = f"label={PROJECT_LABEL}={docker.project}"
    ids = docker.call("ps", "-aq", "--no-trunc", "--filter", label).decode("ascii").splitlines()
    require(len(ids) == len(ROLES) and len(set(ids)) == len(ids) and all(SHA256.fullmatch(i) for i in ids),
            "Expected all five candidate containers")
    containers = json.loads(docker.call("container", "inspect", *ids))
    require({container["Id"] for container in containers} == set(ids), "Candidate container inventory changed")
    network_ids = docker.call("network", "ls", "-q", "--no-trunc", "--filter", label).decode("ascii").splitlines()
    require(len(network_ids) == 1 and SHA256.fullmatch(network_ids[0]), "Expected one candidate network")
    (network,) = json.loads(docker.call("network", "inspect", network_ids[0]))
    network_name = docker.project + "_devnet"
    require(network["Id"] == network_ids[0] and network["Name"] == network_name
            and network["Internal"] is True and network["Driver"] == "bridge"
            and network["Labels"][PROJECT_LABEL] == docker.project
            and [row["Subnet"] for row in network["IPAM"]["Config"]] == [plan["subnet"]]
            and not set(network.get("Containers") or {}) - set(ids), "Candidate network differs")
    require(not docker.call("volume", "ls", "-q", "--filter", label).strip(),
            "Candidate project owns a persistent volume")
    roles = {}
    for container in containers:
        role = container["Config"]["Labels"][SERVICE_LABEL]
        require(role in ROLES and role not in roles, "Candidate role inventory differs")
        roles[role] = container
    return network["Id"], roles


def staged_project(docker, plan, image, genesis):
    network_id, containers = candidate_resources(docker, plan, image, genesis)
    network_name = docker.project + "_devnet"
    roles = {}
    for role, container in containers.items():
        verify_container(container, docker.project, role, network_name, plan["compose_model"]["services"][role], plan["image_id"])
        roles[role] = {"container_id": container["Id"], "state": container["State"]["Status"]}
    return {
        "schema": "ptlc-rc3-staged-candidate-v1",
        "project": docker.project,
        "network_id": network_id,
        "subnet": plan["subnet"],
        "image_id": plan["image_id"],
        "genesis_momentum": plan["genesis_momentum"],
        "candidate_chain_id": plan["candidate_chain_id"],
        "compose_plan_sha256": plan["compose_plan_sha256"],
        "roles": roles,
        "runtime": "NOT_RUN",
        "action_permission": "none",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("create", "verify"))
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--socket", required=True, type=Path)
    args = parser.parse_args()
    try:
        plan = read_plan(args.plan, read_record(PREFLIGHT))
        image, genesis = read_record(CANDIDATE), read_record(QUALIFICATION)
        require(plan["image_id"] == image["image_id"] and plan["genesis_momentum"] == genesis["candidate_genesis_momentum"]
                and plan["candidate_chain_id"] == genesis["candidate_chain_id"], "Candidate plan identity differs")
        docker = Docker(plan["project"], args.socket, transport="libp2p")
        if args.mode == "create":
            return create_staged(docker, plan, image, genesis)
        print(json.dumps(staged_project(docker, plan, image, genesis), sort_keys=True))
        return 0
    except (Refused, TypeError, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Candidate staging unavailable") + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
