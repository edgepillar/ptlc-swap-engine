import io
import json
import struct
import unittest

from import_image import check_node_elf
from runner import Docker, PILLARS, RELAYS, REVISION, ROLES, TREE, Refused, model


PROJECT = "ptlc-rc3-test"
IMAGE_ID = "sha256:" + "9" * 64
GENESIS = "8" * 64


class SimulatedDocker(Docker):
    def __init__(self, fault=None):
        self.project = PROJECT
        self.fault = fault
        self.role = None
        self.started = False
        self.probes = []
        self.events = []

    def call(self, *args, **kwargs):
        if args[:2] == ("image", "inspect"):
            image = "sha256:" + "7" * 64 if self.fault == "image" else IMAGE_ID
            return json.dumps([{"Id": image, "Config": {"Labels": {
                "org.opencontainers.image.revision": REVISION, "org.zenon.source-tree": TREE,
            }}}]).encode()
        if args[:2] == ("container", "inspect"):
            return json.dumps([{"Image": IMAGE_ID, "State": {"Running": True},
                "Config": {"Labels": {"com.docker.compose.project": PROJECT, "com.docker.compose.service": self.role}},
                "HostConfig": {"PortBindings": {"35997/tcp": [{}]} if self.fault == "port" else {}, "Privileged": False},
                "NetworkSettings": {"Networks": {PROJECT + "_devnet": {}}},
            }]).encode()
        return b"existing" if args[0] == "ps" and self.fault == "existing" else b""

    def compose(self, *args, **kwargs):
        if args[:5] == ("up", "--detach", "--no-build", "--pull", "never"):
            self.started = True
            if len(args) > 5 and args[5:7] != ("--no-recreate", "--no-deps"):
                raise AssertionError("Unexpected staged startup options")
            self.events.append(("start", args[7:] or tuple(ROLES)))
            return b""
        if args[:2] != ("ps", "--quiet"):
            raise AssertionError("Unexpected Compose command")
        self.role = args[2]
        return b"1" * 64

    def request(self, role, method, params):
        self.probes.append((role, method, params))
        if method == "ledger.getFrontierMomentum" and params == []:
            return {"height": 2}
        if method == "ledger.getMomentumsByHeight" and params == [1, 1]:
            return {"list": [{"height": 1, "hash": "6" * 64 if self.fault == "genesis" else GENESIS}]}
        if method == "ledger.getMomentumsByHeight" and params == [2, 1]:
            self.events.append(("momentum", role))
            value = "7" if self.fault == "split" and role == "pillar2" else "a"
            return {"list": [{"height": 2, "hash": value * 64}]}
        raise AssertionError("Unexpected local RPC method")


class RunnerTests(unittest.TestCase):
    def test_model_keeps_the_stock_roles_on_one_internal_network(self):
        defaults = model()
        self.assertTrue(defaults["networks"]["devnet"]["internal"])
        self.assertEqual(defaults["services"].keys(), ROLES.keys())
        for service in defaults["services"].values():
            self.assertTrue({"ports", "volumes", "build"}.isdisjoint(service))

    def test_readiness_checks_every_role(self):
        docker = SimulatedDocker()
        self.assertEqual(docker.launch(IMAGE_ID, GENESIS), {role: 2 for role in ROLES})
        self.assertEqual(len(docker.probes), 2 * len(ROLES))

    def test_staging_requires_one_exact_pillar_momentum_before_relays(self):
        docker = SimulatedDocker()
        self.assertEqual(docker.launch_staged(IMAGE_ID, GENESIS), {
            "common_momentum": {"height": 2, "hash": "a" * 64},
            "frontier_heights": {role: 2 for role in ROLES},
        })
        self.assertEqual(docker.events[:5], [
            ("start", PILLARS), *(("momentum", role) for role in PILLARS), ("start", RELAYS),
        ])
        split = SimulatedDocker("split")
        with self.assertRaisesRegex(Refused, "disagree on the selected momentum"):
            split.launch_staged(IMAGE_ID, GENESIS)
        self.assertNotIn(("start", RELAYS), split.events)

    def test_refusals_preserve_existing_resources_and_precede_ready(self):
        for fault, message, started, probes in (
            ("existing", "Compose project already owns resources", False, 0),
            ("image", "Local RC3 image pin differs", False, 0),
            ("port", "Started container isolation differs", True, 0),
            ("genesis", "Local devnet genesis differs", True, 2),
        ):
            with self.subTest(fault=fault):
                docker = SimulatedDocker(fault)
                with self.assertRaisesRegex(Refused, message):
                    docker.launch(IMAGE_ID, GENESIS)
                self.assertIs(docker.started, started)
                self.assertEqual(len(docker.probes), probes)

    def test_node_image_requires_arm64_and_static_linking(self):
        header = bytearray(120)
        header[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", header, 18, 183)
        struct.pack_into("<Q", header, 32, 64)
        struct.pack_into("<HH", header, 54, 56, 1)
        check_node_elf(io.BytesIO(header), len(header))
        struct.pack_into("<I", header, 64, 3)
        with self.assertRaisesRegex(Refused, "must use static linking"):
            check_node_elf(io.BytesIO(header), len(header))
        struct.pack_into("<H", header, 18, 62)
        with self.assertRaisesRegex(Refused, "not a Linux ARM64 ELF"):
            check_node_elf(io.BytesIO(header), len(header))
