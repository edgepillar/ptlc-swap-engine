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
SEQUENTIAL_GROUPS = ((PILLARS[0],), RELAYS, (PILLARS[1],), (PILLARS[2],))
PROJECT = re.compile(r"ptlc-rc3-[a-z0-9][a-z0-9-]{0,30}")
SHA256 = re.compile(r"[a-f0-9]{64}")
PTLC_SPORK = "e59f1e97f1096a18c2bc8421345b2633b11b839adb153e96dc65034c95f83f8d"
SPORK_PAGE_SIZE = 50
NETWORK_PREFIX = {"stock": "172.30.0.", "libp2p": "192.168.243."}
LIBP2P_CONFIG = "/root/.znn/ptlc-libp2p.json"
LIBP2P_STARTUP = r"""set -eu
/usr/bin/busybox sed -e 's/172\.30\.0\./192.168.243./g' -e 's/"Net": {/"Net": {\n    "P2PBackend": "libp2p",/' "/devnet/$$ZNND_ROLE/config.json" > /root/.znn/ptlc-libp2p.json
exec /entrypoint.sh --config /root/.znn/ptlc-libp2p.json"""
LIBP2P_CONFIG_SHA256 = {
    "pillar": "a5ab70bb16d37c63a135a33fc6ca0789b18fff1489fe1193d4f02eefa5c901ad",
    "rpc": "22b704ab91a1fb9800e551e52f757bd55e89b6e60709f1913fd7d63abcf1f7b4",
    "pillar2": "325183eec0ba145c0dedda6492eb5a9af1abc2150a362539b004f2b263f19aab",
    "pillar3": "081d930a10dfc975be6f260c3874ca377cf1ae677f1ad5d67ad3e46e7a7baf8c",
    "observer": "3c6b7cb5d40446b5c4d3fdfab4c78f25a3b990e501f725acefab83cd1dfb95f9",
}


class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def model(transport="stock", *, image=IMAGE, network_prefix=None):
    prefix = NETWORK_PREFIX[transport] if network_prefix is None else network_prefix
    services = {
        role: {
            "image": image,
            "pull_policy": "never",
            "restart": "no",
            "environment": {"ZNND_ROLE": role},
            "tmpfs": ["/root/.znn:rw,nosuid,size=256m"],
            "networks": {"devnet": {"ipv4_address": f"{prefix}{address}"}},
        }
        for role, address in ROLES.items()
    }
    if transport == "libp2p":
        startup = LIBP2P_STARTUP.replace(NETWORK_PREFIX["libp2p"], prefix)
        for service in services.values():
            service.update({"entrypoint": ["/bin/sh", "-c", startup],
                            "mem_limit": "512m", "security_opt": ["no-new-privileges:true"]})
    return {"services": services, "networks": {"devnet": {"internal": True, "driver": "bridge",
            "ipam": {"config": [{"subnet": f"{prefix}0/24"}]}}}}


def reported_ptlc_state(page, frontier_height):
    count = page["count"]
    rows = page["list"]
    require(type(count) is int and 0 <= count <= SPORK_PAGE_SIZE
            and isinstance(rows, list) and len(rows) == count, "Spork inventory is incomplete")
    ids = [row["id"] for row in rows]
    require(all(isinstance(value, str) and SHA256.fullmatch(value) for value in ids)
            and len(set(ids)) == count, "Spork inventory has invalid or duplicate IDs")
    if PTLC_SPORK not in ids:
        return {"status": "ABSENT", "entry_count": count}
    row = rows[ids.index(PTLC_SPORK)]
    activated = row["activated"]
    height = row["enforcementHeight"]
    require(type(activated) is bool and type(height) is int and height >= 0, "PTLC spork fields are invalid")
    status = "INACTIVE"
    if activated:
        status = "REPORTED_ACTIVE" if frontier_height > 1 and frontier_height >= height else "SCHEDULED"
    return {"status": status, "entry_count": count, "activated": activated, "enforcement_height": height}


def shared_ptlc_state(observations):
    samples = [observations[role] for role in ROLES]
    if any(sample["status"] == "FRONTIER_CHANGED" for sample in samples):
        return {"status": "UNRESOLVED", "reason": "frontier_changed"}
    first = samples[0]
    if any(sample["frontier"] != first["frontier"] for sample in samples[1:]):
        return {"status": "UNRESOLVED", "reason": "different_frontiers"}
    report = {"frontier": first["frontier"]}
    fields = ("status", "activated", "enforcement_height")
    selected = tuple(first.get(field) for field in fields)
    if any(tuple(sample.get(field) for field in fields) != selected for sample in samples[1:]):
        return {**report, "status": "UNRESOLVED", "reason": "spork_disagreement"}
    return {**report, **{field: first[field] for field in fields if field in first}}


class Docker:
    def __init__(self, project, socket=None, *, transport="stock", plan=None):
        self.command = ["docker"]
        if socket is not None:
            require(socket.is_absolute() and socket.is_socket(), "Local Docker socket unavailable")
            self.command.extend(["--host", f"unix://{socket}"])
        self.project = project
        self.transport = transport
        self.plan = plan
        self.environment = {key: value for key, value in os.environ.items()
                            if not key.startswith(("DOCKER_", "COMPOSE_"))}

    def call(self, *args, payload=None, timeout=25):
        result = subprocess.run([*self.command, *args], env=self.environment, input=payload,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        require(result.returncode == 0, "Docker command failed")
        require(len(result.stdout) <= 256 * 1024, "Docker output exceeds the read bound")
        return result.stdout

    def compose(self, *args, timeout=25, plan=None):
        selected = self.plan if plan is None else plan
        payload = json.dumps(model(self.transport) if selected is None else selected).encode("ascii")
        return self.call("compose", "--env-file", os.devnull, "--project-name", self.project,
                         "--file", "-", *args, payload=payload, timeout=timeout)

    def inspect_model(self, plan=None):
        effective = json.loads(self.compose("config", "--format", "json", plan=plan))
        selected = self.plan if plan is None else plan
        expected = model(self.transport) if selected is None else selected
        require(effective["name"] == self.project and effective["services"].keys() == ROLES.keys(),
                "Compose project or roles differ")
        network = effective["networks"]["devnet"]
        require(network["internal"] is True and len(effective["networks"]) == 1
                and network["ipam"] == expected["networks"]["devnet"]["ipam"],
                "Compose network is not isolated")
        for role, service in effective["services"].items():
            proposed = expected["services"][role]
            require(service["image"] == proposed["image"] and service["pull_policy"] == "never"
                    and service["environment"] == {"ZNND_ROLE": role}
                    and service["tmpfs"] == ["/root/.znn:rw,nosuid,size=256m"]
                    and service["networks"] == proposed["networks"]
                    and service.get("entrypoint") == proposed.get("entrypoint")
                    and not any(service.get(field) for field in ("build", "ports", "volumes", "privileged", "network_mode")),
                    "Compose service differs from the isolated plan")
        return effective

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
        reply = json.loads(self.rpc_bytes(role, payload))
        require(isinstance(reply, dict) and reply.get("jsonrpc") == "2.0" and type(reply.get("id")) is int and reply["id"] == 1
                and reply.get("error") is None and "result" in reply, "Unexpected local RPC reply")
        return reply["result"]

    def rpc_bytes(self, role, payload):
        return self.exec_read(role, "wget", "-qO-", "-T", "4",
                            "--post-data", payload, "--header", "Content-Type: application/json",
                            "http://127.0.0.1:35997", timeout=10)

    def exec_read(self, target, *args, timeout=25):
        if target in ROLES:
            return self.compose("exec", "-T", "--interactive=false", target, *args, timeout=timeout)
        require(SHA256.fullmatch(target), "Expected a full local container ID")
        return self.call("container", "exec", target, *args, timeout=timeout)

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
        if self.transport == "libp2p":
            for role in roles:
                content = self.compose("exec", "-T", "--interactive=false", role, "/usr/bin/busybox",
                                       "sha256sum", LIBP2P_CONFIG).decode("ascii").split()
                require(content == [LIBP2P_CONFIG_SHA256[role], LIBP2P_CONFIG], "Active transport config differs")

    def frontier_height(self, role):
        frontier = self.request(role, "ledger.getFrontierMomentum", [])
        height = frontier["height"]
        require(type(height) is int and height >= 1, "Unexpected local frontier height")
        return height

    def frontier_id(self, role):
        row = self.request(role, "ledger.getFrontierMomentum", [])
        height = row["height"]
        value = row["hash"]
        require(type(height) is int and height >= 1 and isinstance(value, str)
                and SHA256.fullmatch(value) and value != "0" * 64, "Unexpected local frontier momentum")
        return {"height": height, "hash": value}

    def observe_ptlc_state(self, role):
        before = self.frontier_id(role)
        page = self.request(role, "embedded.spork.getAll", [0, SPORK_PAGE_SIZE])
        after = self.frontier_id(role)
        if after != before:
            return {"status": "FRONTIER_CHANGED", "before": before, "after": after}
        return {"frontier": before, **reported_ptlc_state(page, before["height"])}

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

    def launch_staged(self, image_id, genesis, *, sequential=False):
        self.require_empty_project()
        self.verify_image(image_id)
        groups = SEQUENTIAL_GROUPS if sequential else (PILLARS, RELAYS)
        roles = ()
        checkpoint = None
        for group in groups:
            self.start_roles(image_id, group)
            self.wait_for_genesis(group, genesis)
            roles = (*roles, *group)
            checkpoint, heights = self.wait_for_shared_momentum(roles, selected=checkpoint)
        return {"common_momentum": checkpoint, "frontier_heights": heights}

    def verify_internal_network(self):
        network_name = self.project + "_devnet"
        (network,) = json.loads(self.call("network", "inspect", network_name))
        labels = network["Labels"] or {}
        require(network["Internal"] is True and labels.get("com.docker.compose.project") == self.project,
                "Running devnet network differs from the isolated plan")

    def observe_progress(self, image_id, genesis, checkpoint_hash):
        self.verify_image(image_id)
        self.verify_internal_network()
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
    parser.add_argument("--ptlc-state", action="store_true", help="Read the reported PTLC spork state on each role")
    parser.add_argument("--transport", choices=NETWORK_PREFIX, default="stock")
    startup_order = parser.add_mutually_exclusive_group()
    startup_order.add_argument("--staged", action="store_true", help="Start relays after the pillars agree on momentum 2")
    startup_order.add_argument("--sequential", action="store_true", help="Verify the pinned momentum after each group joins")
    args = parser.parse_args()
    try:
        require(PROJECT.fullmatch(args.project), "Use a fresh ptlc-rc3 project name")
        require(args.mode != "observe" or not (args.staged or args.sequential), "Observation does not start containers")
        require(args.mode == "observe" or args.checkpoint_hash is None, "Use the checkpoint hash for observation")
        require(not args.ptlc_state or args.mode == "observe", "Use the PTLC state check for observation")
        docker = Docker(args.project, args.socket if args.mode != "plan" else None, transport=args.transport)
        docker.inspect_model()
        report = {"source_revision": REVISION, "source_tree": TREE, "runtime": "NOT_RUN",
                  "roles": list(ROLES), "host_ports": 0}
        if args.transport != "stock":
            report["transport"] = args.transport
        if args.sequential:
            report["startup_order"] = SEQUENTIAL_GROUPS
        if args.mode != "plan":
            require(args.image_id and args.image_id.startswith("sha256:") and SHA256.fullmatch(args.image_id[7:]),
                    "Pass the selected local image ID")
            require(args.genesis_momentum and SHA256.fullmatch(args.genesis_momentum)
                    and args.genesis_momentum != "0" * 64, "Pass the independently computed genesis momentum")
            if args.mode == "observe":
                require(args.checkpoint_hash and SHA256.fullmatch(args.checkpoint_hash)
                        and args.checkpoint_hash != "0" * 64, "Pass the pinned staged checkpoint hash")
                report.update(docker.observe_progress(args.image_id, args.genesis_momentum, args.checkpoint_hash))
                if args.ptlc_state:
                    samples = {role: docker.observe_ptlc_state(role) for role in ROLES}
                    report["reported_ptlc_spork"] = samples
                    report["shared_reported_ptlc_spork"] = shared_ptlc_state(samples)
            elif args.staged or args.sequential:
                report.update(docker.launch_staged(args.image_id, args.genesis_momentum, sequential=args.sequential))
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
