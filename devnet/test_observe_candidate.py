import unittest
from unittest.mock import Mock, call, patch

from observe_candidate import observe_candidate
from runner import Docker, LIBP2P_CONFIG, ROLES, Refused, model


class ObserveCandidateTests(unittest.TestCase):
    def setUp(self):
        self.docker = Mock(spec=Docker)
        self.docker.project = "ptlc-rc3-candidate-test"
        self.plan = {
            "image_id": "sha256:" + "1" * 64,
            "candidate_chain_id": 619,
            "compose_plan_sha256": "2" * 64,
            "genesis_momentum": "3" * 64,
            "compose_model": model("libp2p"),
        }
        self.staged = {"network_id": "4" * 64, "roles": {
            role: {"container_id": f"{number:064x}"} for role, number in ROLES.items()
        }}
        self.containers = {
            role: {"Id": entry["container_id"], "State": {
                "Status": "created", "Running": False, "StartedAt": "0001-01-01T00:00:00Z",
            }} for role, entry in self.staged["roles"].items()
        }

    def observe(self):
        resources = (self.staged["network_id"], self.containers)
        with patch("observe_candidate.candidate_resources", return_value=resources):
            with patch("observe_candidate.verify_container_settings"):
                return observe_candidate(self.docker, self.plan, {}, {}, self.staged, dict.fromkeys(ROLES, "5" * 64))

    def test_created_or_incomplete_projects_use_no_rpc(self):
        self.assertEqual(self.observe()["runtime"], "NOT_STARTED")
        self.containers["pillar"]["State"] = {"Status": "running", "Running": True}
        self.assertEqual(self.observe()["runtime"], "INCOMPLETE")
        self.docker.exec_read.assert_not_called()
        self.docker.observe_ptlc_state.assert_not_called()

    def test_observation_refuses_replaced_roles_before_rpc(self):
        self.containers["pillar"]["Id"] = "6" * 64
        with self.assertRaisesRegex(Refused, "role identity changed"):
            self.observe()
        self.docker.momentum_hash.assert_not_called()

    def test_running_observation_requires_config_and_genesis_checks(self):
        for row in self.containers.values():
            row["State"] = {"Status": "running", "Running": True}
        self.docker.exec_read.return_value = f'{"6" * 64}  {LIBP2P_CONFIG}\n'.encode("ascii")
        with self.assertRaisesRegex(Refused, "configuration differs"):
            self.observe()
        self.docker.observe_ptlc_state.assert_not_called()
        self.docker.exec_read.reset_mock()
        self.docker.exec_read.return_value = f'{"5" * 64}  {LIBP2P_CONFIG}\n'.encode("ascii")
        self.docker.momentum_hash.return_value = self.plan["genesis_momentum"]
        self.docker.observe_ptlc_state.return_value = {
            "frontier": {"height": 2, "hash": "7" * 64}, "status": "REPORTED_ACTIVE",
            "activated": True, "enforcement_height": 2,
        }
        report = self.observe()
        self.assertEqual(report["runtime"], "READ_ONLY_OBSERVED")
        self.assertEqual(report["chain_id"], self.plan["candidate_chain_id"])
        self.assertEqual(report["shared_reported_ptlc_spork"]["status"], "REPORTED_ACTIVE")
        self.assertEqual(report["reported_ptlc_spork"].keys(), ROLES.keys())
        self.assertEqual(report["action_permission"], "none")
        targets = [self.containers[role]["Id"] for role in ROLES]
        self.assertEqual(self.docker.exec_read.call_args_list,
                         [call(target, "/usr/bin/busybox", "sha256sum", LIBP2P_CONFIG) for target in targets])
        self.assertEqual(self.docker.momentum_hash.call_args_list, [call(target, 1) for target in targets])
        self.assertEqual(self.docker.observe_ptlc_state.call_args_list, [call(target) for target in targets])


if __name__ == "__main__":
    unittest.main()
