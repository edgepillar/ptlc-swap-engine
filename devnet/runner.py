#!/usr/bin/env python3
"""Plan and check a local RC3 devnet with a read-only RPC smoke test."""

import argparse
import json
import os
import re
import subprocess
import time
from pathlib import Path


REVISION = "d44923bb3407adb8fe7649d33e6b4e47af861cd7"
TREE = "6e76b81ca56a1fca3c5de172319681bc371801c9"
IMAGE = "ptlc-go-zenon:0.0.11-rc3"
ROLES = {"pillar": 10, "rpc": 11, "pillar2": 12, "pillar3": 13, "observer": 14}
PILLARS = ("pillar", "pillar2", "pillar3")
RELAYS = ("observer", "rpc")
PROJECT = re.compile(r"ptlc-rc3-[a-z0-9][a-z0-9-]{0,30}")
SHA256 = re.compile(r"[a-f0-9]{64}")


class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def model():
    services = {
        role: {
            "image": IMAGE,
            "pull_policy": "never",
            "restart": "no",
            "environment": {"ZNND_ROLE": role},
            "tmpfs": ["/root/.znn:rw,nosuid,size=256m"],
            "networks": {"devnet": {"ipv4_address": f"172.30.0.{address}"}},
        }
        for role, address in ROLES.items()
    }
    return {"services": services, "networks": {"devnet": {"internal": True, "driver": "bridge",
            "ipam": {"config": [{"subnet": "172.30.0.0/24"}]}}}}


class Docker:
    def __init__(self, project, socket=None):
        self.command = ["docker"]
        if socket is not None:
            require(socket.is_absolute() and socket.is_socket(), "Local Docker socket unavailable")
            self.command.extend(["--host", f"unix://{socket}"])
        self.project = project
        self.environment = {key: value for key, value in os.environ.items()
                            if not key.startswith(("DOCKER_", "COMPOSE_"))}

    def call(self, *args, payload=None, timeout=25):
        result = subprocess.run([*self.command, *args], env=self.environment, input=payload,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        require(result.returncode == 0, "Docker command failed")
        require(len(result.stdout) <= 256 * 1024, "Docker output exceeds the read bound")
        return result.stdout

    def compose(self, *args, timeout=25):
        payload = json.dumps(model()).encode("ascii")
        return self.call("compose", "--env-file", os.devnull, "--project-name", self.project,
                         "--file", "-", *args, payload=payload, timeout=timeout)

    def inspect_model(self):
        effective = json.loads(self.compose("config", "--format", "json"))
        require(effective["name"] == self.project and effective["services"].keys() == ROLES.keys(),
                "Compose project or roles differ")
        require(effective["networks"]["devnet"]["internal"] is True and len(effective["networks"]) == 1,
                "Compose network is not isolated")
        for role, service in effective["services"].items():
            require(service["image"] == IMAGE and service["pull_policy"] == "never"
                    and service["environment"] == {"ZNND_ROLE": role}
                    and service["tmpfs"] == ["/root/.znn:rw,nosuid,size=256m"]
                    and service["networks"] == {"devnet": {"ipv4_address": f"172.30.0.{ROLES[role]}"}}
                    and not any(service.get(field) for field in ("build", "ports", "volumes", "privileged", "network_mode")),
                    "Compose service differs from the isolated plan")

    def require_empty_project(self):
        label = f"label=com.docker.compose.project={self.project}"
        for query in (("ps", "-aq"), ("network", "ls", "-q"), ("volume", "ls", "-q")):
            require(not self.call(*query, "--filter", label).strip(), "Compose project already owns resources")

    def verify_image(self, image_id):
        (image,) = json.loads(self.call("image", "inspect", IMAGE))
        labels = image["Config"]["Labels"] or {}
        require(image["Id"] == image_id and labels.get("org.opencontainers.image.revision") == REVISION
                and labels.get("org.zenon.source-tree") == TREE, "Local RC3 image pin differs")

    def request(self, role, method, params):
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        raw = self.compose("exec", "-T", "--interactive=false", role, "wget", "-qO-", "-T", "4", "--post-data", payload,
                           "--header", "Content-Type: application/json", "http://127.0.0.1:35997", timeout=10)
        reply = json.loads(raw)
        require(isinstance(reply, dict) and reply.get("jsonrpc") == "2.0" and type(reply.get("id")) is int and reply["id"] == 1
                and reply.get("error") is None and "result" in reply, "Unexpected local RPC reply")
        return reply["result"]

    def start_roles(self, image_id, roles=()):
        options = ("--no-recreate", "--no-deps", *roles) if roles else ()
        self.compose("up", "--detach", "--no-build", "--pull", "never", *options, timeout=90)
        self.verify_running_roles(image_id, roles or ROLES)

    def verify_running_roles(self, image_id, roles):
        for role in roles:
            container = self.compose("ps", "--quiet", role).decode("ascii").strip()
            require(SHA256.fullmatch(container), "Expected one running container per role")
            (actual,) = json.loads(self.call("container", "inspect", container))
            labels = actual["Config"]["Labels"] or {}
            require(actual["Image"] == image_id and actual["State"]["Running"] is True,
                    "Started container image or state differs")
            require(labels.get("com.docker.compose.project") == self.project
                    and labels.get("com.docker.compose.service") == role
                    and not actual["HostConfig"]["PortBindings"] and not actual["HostConfig"]["Privileged"]
                    and set(actual["NetworkSettings"]["Networks"]) == {self.project + "_devnet"},
                    "Started container isolation differs")

    def frontier_height(self, role):
        frontier = self.request(role, "ledger.getFrontierMomentum", [])
        height = frontier["height"]
        require(type(height) is int and height >= 1, "Unexpected local frontier height")
        return height

    def momentum_hash(self, role, height):
        (row,) = self.request(role, "ledger.getMomentumsByHeight", [height, 1])["list"]
        value = row["hash"]
        require(type(row["height"]) is int and row["height"] == height and SHA256.fullmatch(value)
                and value != "0" * 64, "Unexpected local momentum returned")
        return value

    def wait_for_genesis(self, roles, genesis):
        deadline = time.monotonic() + 120
        pending = set(roles)
        heights = {}
        while pending:
            for role in sorted(pending):
                require(time.monotonic() < deadline, "Local RPC readiness expired")
                try:
                    frontier = self.request(role, "ledger.getFrontierMomentum", [])
                except (Refused, ValueError, subprocess.TimeoutExpired):
                    continue
                height = frontier["height"]
                require(type(height) is int and height >= 1, "Unexpected local frontier height")
                require(self.momentum_hash(role, 1) == genesis, "Local devnet genesis differs")
                pending.remove(role)
                heights[role] = height
            if pending:
                time.sleep(1)
        return heights

    def wait_for_shared_momentum(self, roles, selected=None):
        deadline = time.monotonic() + 150
        height = selected["height"] if selected is not None else 2
        observed_disagreement = False
        while time.monotonic() < deadline:
            heights = {role: self.frontier_height(role) for role in roles}
            if min(heights.values()) >= height:
                hashes = {self.momentum_hash(role, height) for role in roles}
                if selected is not None:
                    require(hashes == {selected["hash"]}, "Selected pillar momentum changed or differs across roles")
                    return selected, heights
                if len(hashes) == 1:
                    return {"height": height, "hash": hashes.pop()}, heights
                observed_disagreement = True
            time.sleep(2)
        require(not observed_disagreement, "Local roles did not converge on the bootstrap momentum")
        raise Refused("Post-genesis momentum agreement expired")

    def launch(self, image_id, genesis):
        self.require_empty_project()
        self.verify_image(image_id)
        self.start_roles(image_id)
        return self.wait_for_genesis(ROLES, genesis)

    def launch_staged(self, image_id, genesis):
        self.require_empty_project()
        self.verify_image(image_id)
        self.start_roles(image_id, PILLARS)
        self.wait_for_genesis(PILLARS, genesis)
        checkpoint, _ = self.wait_for_shared_momentum(PILLARS)
        self.start_roles(image_id, RELAYS)
        self.wait_for_genesis(RELAYS, genesis)
        _, heights = self.wait_for_shared_momentum(ROLES, selected=checkpoint)
        return {"common_momentum": checkpoint, "frontier_heights": heights}

    def observe_progress(self, image_id, genesis, checkpoint_hash):
        self.verify_image(image_id)
        network_name = self.project + "_devnet"
        (network,) = json.loads(self.call("network", "inspect", network_name))
        labels = network["Labels"] or {}
        require(network["Internal"] is True and labels.get("com.docker.compose.project") == self.project,
                "Running devnet network differs from the isolated plan")
        self.verify_running_roles(image_id, ROLES)
        for role in ROLES:
            require(self.momentum_hash(role, 1) == genesis, "Local devnet genesis differs")
        checkpoint = {"height": 2, "hash": checkpoint_hash}
        _, heights = self.wait_for_shared_momentum(ROLES, selected=checkpoint)
        height = min(heights.values())
        report = {"checkpoint": checkpoint, "frontier_heights": heights, "observed_height": height}
        if height == checkpoint["height"]:
            report["runtime"] = "CHECKPOINT_ONLY"
            return report
        hashes = {self.momentum_hash(role, height) for role in ROLES}
        if len(hashes) != 1:
            report["runtime"] = "LATER_MOMENTUM_DISAGREEMENT"
            return report
        report["common_momentum"] = {"height": height, "hash": hashes.pop()}
        report["runtime"] = "SHARED_PROGRESS_OBSERVED"
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("plan", "start", "observe"))
    parser.add_argument("--project", required=True)
    parser.add_argument("--socket", type=Path, default=Path("/var/run/docker.sock"))
    parser.add_argument("--image-id")
    parser.add_argument("--genesis-momentum")
    parser.add_argument("--checkpoint-hash", help="Pinned height-2 hash from staged startup")
    parser.add_argument("--staged", action="store_true", help="Start relays after the pillars agree on momentum 2")
    args = parser.parse_args()
    try:
        require(PROJECT.fullmatch(args.project), "Use a fresh ptlc-rc3 project name")
        require(args.mode != "observe" or not args.staged, "Observation does not start containers")
        require(args.mode == "observe" or args.checkpoint_hash is None, "Use the checkpoint hash for observation")
        docker = Docker(args.project, args.socket if args.mode != "plan" else None)
        docker.inspect_model()
        report = {"source_revision": REVISION, "source_tree": TREE, "runtime": "NOT_RUN",
                  "roles": list(ROLES), "host_ports": 0}
        if args.mode != "plan":
            require(args.image_id and args.image_id.startswith("sha256:") and SHA256.fullmatch(args.image_id[7:]),
                    "Pass the selected local image ID")
            require(args.genesis_momentum and SHA256.fullmatch(args.genesis_momentum)
                    and args.genesis_momentum != "0" * 64, "Pass the independently computed genesis momentum")
            if args.mode == "observe":
                require(args.checkpoint_hash and SHA256.fullmatch(args.checkpoint_hash)
                        and args.checkpoint_hash != "0" * 64, "Pass the pinned staged checkpoint hash")
                report.update(docker.observe_progress(args.image_id, args.genesis_momentum, args.checkpoint_hash))
            elif args.staged:
                report.update(docker.launch_staged(args.image_id, args.genesis_momentum))
                report["runtime"] = "POST_GENESIS_AGREEMENT"
            else:
                report["frontier_heights"] = docker.launch(args.image_id, args.genesis_momentum)
                report["runtime"] = "READ_ONLY_READY"
            report["image_id"] = args.image_id
            report["genesis_momentum"] = args.genesis_momentum
    except (Refused, ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Devnet input or response unavailable") + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
