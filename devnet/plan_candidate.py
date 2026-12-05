#!/usr/bin/env python3
"""Validate the local PTLC candidate image and an isolated Compose plan."""

import argparse
import hashlib
import ipaddress
import json
import subprocess
from pathlib import Path

from prepare_genesis import QUALIFICATION, read_record
from runner import Docker, PROJECT, REVISION, ROLES, SHA256, TREE, Refused, model, require


CANDIDATE = QUALIFICATION.with_name("rc3-derived-local-ptlc-image.json")
SUBNET = ipaddress.ip_network("192.168.244.0/24")
NETWORK_PREFIX = "192.168.244."
MEMORY_LIMIT_BYTES = 512 * 1024 * 1024


def verify_image(docker, image, genesis):
    identity = image["image_id"]
    (current,) = json.loads(docker.call("image", "inspect", identity))
    config = current["Config"]
    labels = config["Labels"]
    require(current["Id"] == identity and current["Os"] == "linux" and current["Architecture"] == "arm64"
            and current["RootFS"]["Layers"] == [*image["base_diff_ids"], image["result_layer_diff_id"]]
            and labels["org.opencontainers.image.revision"] == REVISION
            and labels["org.zenon.source-tree"] == TREE
            and labels["org.zenon.ptlc.genesis-sha256"] == genesis["candidate_genesis_sha256"]
            and config["Entrypoint"] == ["/entrypoint.sh"],
            "Local PTLC candidate image differs")


def require_available_subnet(docker):
    ids = docker.call("network", "ls", "--quiet", "--no-trunc").decode("ascii").splitlines()
    require(all(SHA256.fullmatch(network_id) for network_id in ids), "Unrecognized Docker network identifier")
    if not ids:
        return
    networks = json.loads(docker.call("network", "inspect", *ids))
    require({network["Id"] for network in networks} == set(ids), "Docker network inventory changed")
    for network in networks:
        for entry in network["IPAM"].get("Config") or []:
            if entry.get("Subnet"):
                subnet = ipaddress.ip_network(entry["Subnet"], strict=False)
                require(not SUBNET.overlaps(subnet), "Candidate subnet overlaps an existing Docker network")


def candidate_plan(docker, image, genesis):
    identity = image["image_id"]
    require(image["schema"] == "ptlc-rc3-derived-local-image-v1"
            and image["source_revision"] == genesis["source_revision"] == REVISION
            and image["source_tree"] == genesis["source_tree"] == TREE
            and image["genesis_sha256"] == genesis["candidate_genesis_sha256"]
            and image["candidate_genesis_momentum"] == genesis["candidate_genesis_momentum"]
            and image["candidate_chain_id"] == genesis["candidate_chain_id"]
            and image["probe_started"] is False and image["probe_removed"] is True
            and identity.startswith("sha256:") and SHA256.fullmatch(identity[7:]),
            "Verified PTLC image and native genesis records differ")
    docker.require_empty_project()
    verify_image(docker, image, genesis)
    require_available_subnet(docker)

    plan = model("libp2p", image=identity, network_prefix=NETWORK_PREFIX)
    effective = docker.inspect_model(plan)
    require(effective["networks"]["devnet"]["driver"] == "bridge"
            and not effective.get("volumes"), "Candidate network or volumes differ")
    require(all(service.get("security_opt") == ["no-new-privileges:true"]
                and service.get("mem_limit") in (MEMORY_LIMIT_BYTES, str(MEMORY_LIMIT_BYTES))
                and service.get("restart") == "no" for service in effective["services"].values()),
            "Candidate resource or security limits differ")
    plan_sha256 = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
    return {
        "schema": "ptlc-rc3-candidate-compose-plan-v1",
        "project": docker.project,
        "candidate_chain_id": genesis["candidate_chain_id"],
        "genesis_momentum": genesis["candidate_genesis_momentum"],
        "image_id": identity,
        "subnet": str(SUBNET),
        "roles": list(ROLES),
        "compose_plan_sha256": plan_sha256,
        "compose_model": plan,
        "runtime": "NOT_RUN",
        "action_permission": "none",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--socket", required=True, type=Path)
    args = parser.parse_args()
    try:
        require(PROJECT.fullmatch(args.project), "Use a fresh ptlc-rc3 project name")
        docker = Docker(args.project, args.socket, transport="libp2p")
        report = candidate_plan(docker, read_record(CANDIDATE), read_record(QUALIFICATION))
    except (Refused, ValueError, TypeError, KeyError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Candidate plan unavailable") + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
