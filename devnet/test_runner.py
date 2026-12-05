import io
import json
import struct
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from import_image import check_node_elf
from runner import (
    Docker, LIBP2P_CONFIG, LIBP2P_CONFIG_SHA256, PILLARS, RELAYS,
    PTLC_SPORK, REVISION, ROLES, SEQUENTIAL_GROUPS, SPORK_PAGE_SIZE, TREE,
    Refused, main, model, reported_ptlc_state, shared_ptlc_state,
)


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
        self.transport = "stock"
        self.plan = None

    def call(self, *args, **kwargs):
        if args[:2] == ("image", "inspect"):
            image = "sha256:" + "7" * 64 if self.fault == "image" else IMAGE_ID
            return json.dumps([{"Id": image, "Config": {"Labels": {
                "org.opencontainers.image.revision": REVISION, "org.zenon.source-tree": TREE,
            }}}]).encode()
        if args[:2] == ("network", "inspect"):
            return json.dumps([{"Internal": self.fault != "external_network",
                                "Labels": {"com.docker.compose.project": PROJECT}}]).encode()
        if args[:2] == ("container", "inspect"):
            return json.dumps([{"Image": IMAGE_ID, "State": {"Running": True},
                "Config": {"Labels": {"com.docker.compose.project": PROJECT, "com.docker.compose.service": self.role}},
                "HostConfig": {"PortBindings": {"35997/tcp": [{}]} if self.fault == "port" else {}, "Privileged": False},
                "NetworkSettings": {"Networks": {PROJECT + "_devnet": {}}},
            }]).encode()
        return b"existing" if args[0] == "ps" and self.fault == "existing" else b""

    def compose(self, *args, **kwargs):
        if args == ("config", "--format", "json"):
            return json.dumps({"name": PROJECT, **model(self.transport)}).encode()
        if args[:5] == ("up", "--detach", "--no-build", "--pull", "never"):
            self.started = True
            if len(args) > 5 and args[5:7] != ("--no-recreate", "--no-deps"):
                raise AssertionError("Unexpected staged startup options")
            self.events.append(("start", args[7:] or tuple(ROLES)))
            return b""
        if args[:3] == ("exec", "-T", "--interactive=false"):
            role = args[3]
            if args[4:] != ("/usr/bin/busybox", "sha256sum", LIBP2P_CONFIG):
                raise AssertionError("Unexpected configuration check")
            digest = "0" * 64 if self.fault == "config_digest" else LIBP2P_CONFIG_SHA256[role]
            return f"{digest}  {LIBP2P_CONFIG}\n".encode("ascii")
        if args[:2] != ("ps", "--quiet"):
            raise AssertionError("Unexpected Compose command")
        self.role = args[2]
        return b"1" * 64

    def request(self, role, method, params):
        self.probes.append((role, method, params))
        if method == "ledger.getFrontierMomentum" and params == []:
            if self.fault in {"progress", "later_split"}:
                return {"height": 8 if role in RELAYS else 9, "hash": "b" * 64}
            if self.fault == "frontier_changes" and len(self.probes) > 1:
                return {"height": 3, "hash": "b" * 64}
            return {"height": 2, "hash": "a" * 64}
        if method == "embedded.spork.getAll" and params == [0, SPORK_PAGE_SIZE]:
            return {"count": 1, "list": [{"id": "3" * 64}]}
        if method == "ledger.getMomentumsByHeight" and params == [1, 1]:
            return {"list": [{"height": 1, "hash": "6" * 64 if self.fault == "genesis" else GENESIS}]}
        if method == "ledger.getMomentumsByHeight" and params == [2, 1]:
            sample = ("momentum", role)
            self.events.append(sample)
            value = "a"
            if role == "pillar2" and (self.fault == "split"
                                      or (self.fault == "transient_split" and self.events.count(sample) == 1)):
                value = "7"
            if self.fault == "changed_checkpoint" and ("start", RELAYS) in self.events:
                value = "9"
            if self.fault == "late_pillar_diverges" and role == "pillar2":
                value = "7"
            return {"list": [{"height": 2, "hash": value * 64}]}
        if method == "ledger.getMomentumsByHeight" and params == [8, 1]:
            value = "9" if self.fault == "later_split" and role == "observer" else "b"
            return {"list": [{"height": 8, "hash": value * 64}]}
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

    def test_staging_waits_for_the_initial_split_to_resolve(self):
        docker = SimulatedDocker("transient_split")
        with patch("runner.time.sleep"):
            result = docker.launch_staged(IMAGE_ID, GENESIS)
        self.assertEqual(result["common_momentum"], {"height": 2, "hash": "a" * 64})
        samples = [("momentum", role) for role in PILLARS]
        self.assertEqual(docker.events, [
            ("start", PILLARS), *samples, *samples, ("start", RELAYS),
            *(("momentum", role) for role in (*PILLARS, *RELAYS)),
        ])

    def test_staging_leaves_relays_down_if_the_split_persists(self):
        docker = SimulatedDocker("split")
        with patch("runner.time.monotonic", side_effect=range(0, 1000, 10)), patch("runner.time.sleep"):
            with self.assertRaisesRegex(Refused, "did not converge on the bootstrap momentum"):
                docker.launch_staged(IMAGE_ID, GENESIS)
        self.assertNotIn(("start", RELAYS), docker.events)

    def test_staging_refuses_a_replaced_checkpoint_even_if_all_roles_agree(self):
        docker = SimulatedDocker("changed_checkpoint")
        with self.assertRaisesRegex(Refused, "Selected pillar momentum changed"):
            docker.launch_staged(IMAGE_ID, GENESIS)
        self.assertIn(("start", RELAYS), docker.events)

    def test_sequential_startup_checks_every_active_role_before_the_next_group(self):
        docker = SimulatedDocker()
        result = docker.launch_staged(IMAGE_ID, GENESIS, sequential=True)
        self.assertEqual(result["common_momentum"], {"height": 2, "hash": "a" * 64})
        self.assertEqual(set(result["frontier_heights"]), set(ROLES))
        active = ()
        expected = []
        for group in SEQUENTIAL_GROUPS:
            active = (*active, *group)
            expected.append(("start", group))
            expected.extend(("momentum", role) for role in active)
        self.assertEqual(docker.events, expected)

    def test_sequential_startup_leaves_the_final_pillar_down_after_disagreement(self):
        docker = SimulatedDocker("late_pillar_diverges")
        with self.assertRaisesRegex(Refused, "Selected pillar momentum changed"):
            docker.launch_staged(IMAGE_ID, GENESIS, sequential=True)
        self.assertEqual([roles for event, roles in docker.events if event == "start"], list(SEQUENTIAL_GROUPS[:-1]))

    def test_observation_distinguishes_progress_from_a_stale_or_split_view(self):
        for fault, status, height, later in (
            (None, "CHECKPOINT_ONLY", 2, None),
            ("progress", "SHARED_PROGRESS_OBSERVED", 8, {"height": 8, "hash": "b" * 64}),
            ("later_split", "LATER_MOMENTUM_DISAGREEMENT", 8, None),
        ):
            with self.subTest(fault=fault):
                docker = SimulatedDocker(fault)
                result = docker.observe_progress(IMAGE_ID, GENESIS, "a" * 64)
                self.assertEqual(result["runtime"], status)
                self.assertEqual(result["observed_height"], height)
                self.assertEqual(result.get("common_momentum"), later)
                self.assertFalse(docker.started)

    def test_observation_refuses_an_external_network_or_a_mismatched_checkpoint(self):
        docker = SimulatedDocker("external_network")
        with self.assertRaisesRegex(Refused, "network differs"):
            docker.observe_progress(IMAGE_ID, GENESIS, "a" * 64)
        self.assertFalse(docker.probes)
        docker = SimulatedDocker("progress")
        with self.assertRaisesRegex(Refused, "Selected pillar momentum changed"):
            docker.observe_progress(IMAGE_ID, GENESIS, "7" * 64)
        self.assertFalse(docker.started)

    def test_observe_cli_selects_the_explicit_daemon(self):
        selected_socket = Path.cwd() / "selected-docker.sock"
        args = [
            "runner.py", "observe", "--project", PROJECT, "--socket", str(selected_socket),
            "--image-id", IMAGE_ID, "--genesis-momentum", GENESIS, "--checkpoint-hash", "a" * 64,
            "--ptlc-state",
        ]
        docker = SimulatedDocker("progress")
        with patch("sys.argv", args), patch("runner.Docker", return_value=docker) as factory:
            with redirect_stdout(io.StringIO()) as output:
                main()
        factory.assert_called_once_with(PROJECT, selected_socket, transport="stock")
        report = json.loads(output.getvalue())
        self.assertEqual(report["runtime"], "SHARED_PROGRESS_OBSERVED")
        self.assertEqual(set(report["reported_ptlc_spork"]), set(ROLES))
        for role in ROLES:
            self.assertEqual(report["reported_ptlc_spork"][role]["status"], "ABSENT")
        self.assertEqual(report["shared_reported_ptlc_spork"],
                         {"status": "UNRESOLVED", "reason": "different_frontiers"})
        self.assertFalse(docker.started)

    def test_shared_spork_report_requires_one_frontier_and_matching_status(self):
        frontier = {"height": 8, "hash": "a" * 64}
        active = {"frontier": frontier, "status": "REPORTED_ACTIVE", "activated": True,
                  "enforcement_height": 4}
        absent = {"frontier": frontier, "status": "ABSENT"}
        samples = dict.fromkeys(ROLES, active)
        self.assertEqual(shared_ptlc_state(samples), active)
        for last, reason in (
            ({"status": "FRONTIER_CHANGED"}, "frontier_changed"),
            ({**active, "frontier": {"height": 8, "hash": "b" * 64}}, "different_frontiers"),
            ({**active, "enforcement_height": 5}, "spork_disagreement"),
            (absent, "spork_disagreement"),
        ):
            with self.subTest(reason=reason, last=last):
                self.assertEqual(shared_ptlc_state({**samples, "observer": last})["reason"], reason)
        self.assertEqual(shared_ptlc_state(dict.fromkeys(ROLES, absent)), absent)

    def test_spork_report_distinguishes_absent_inactive_and_enforcement_height(self):
        self.assertEqual(reported_ptlc_state({"count": 0, "list": []}, 2)["status"], "ABSENT")
        for activated, frontier, enforcement, expected in (
            (False, 4, 2, "INACTIVE"),
            (True, 1, 0, "SCHEDULED"),
            (True, 3, 4, "SCHEDULED"),
            (True, 4, 4, "REPORTED_ACTIVE"),
        ):
            with self.subTest(activated=activated, frontier=frontier):
                row = {"id": PTLC_SPORK, "activated": activated, "enforcementHeight": enforcement}
                self.assertEqual(reported_ptlc_state({"count": 1, "list": [row]}, frontier)["status"], expected)

    def test_spork_report_refuses_incomplete_or_ambiguous_pages(self):
        row = {"id": PTLC_SPORK, "activated": True, "enforcementHeight": 2}
        for page, reason in (
            ({"count": 2, "list": [row]}, "incomplete"),
            ({"count": 2, "list": [row, row]}, "duplicate IDs"),
            ({"count": 1, "list": [{**row, "activated": 1}]}, "fields are invalid"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(Refused, reason):
                    reported_ptlc_state(page, 2)

    def test_spork_report_marks_a_moving_frontier_as_unresolved(self):
        result = SimulatedDocker("frontier_changes").observe_ptlc_state("pillar")
        self.assertEqual(result["status"], "FRONTIER_CHANGED")
        self.assertEqual(result["before"]["height"], 2)
        self.assertEqual(result["after"]["height"], 3)
        self.assertNotIn("entry_count", result)

    def test_libp2p_profile_uses_an_internal_network_and_checks_active_configs(self):
        docker = SimulatedDocker()
        docker.transport = "libp2p"
        docker.inspect_model()
        plan = model("libp2p")
        self.assertNotEqual(plan["networks"], model()["networks"])
        self.assertEqual(docker.launch(IMAGE_ID, GENESIS), {role: 2 for role in ROLES})

        docker = SimulatedDocker("config_digest")
        docker.transport = "libp2p"
        with self.assertRaisesRegex(Refused, "Active transport config differs"):
            docker.launch(IMAGE_ID, GENESIS)
        self.assertFalse(docker.probes)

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
