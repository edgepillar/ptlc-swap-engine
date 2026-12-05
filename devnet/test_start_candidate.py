import io
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock, patch

from runner import Docker, ROLES, SEQUENTIAL_GROUPS, Refused
from start_candidate import start_batches, start_candidate


class StartCandidateTests(unittest.TestCase):
    def setUp(self):
        self.docker = Mock(spec=Docker)
        self.plan = {"genesis_momentum": "1" * 64}
        self.expected = dict.fromkeys(ROLES, "2" * 64)
        self.checkpoint = {"height": 2, "hash": "3" * 64}
        self.containers = {role: {"Id": f"{number:064x}", "State": {
            "Status": "created", "Running": False, "StartedAt": "0001-01-01T00:00:00Z",
        }} for role, number in ROLES.items()}
        self.docker.call.side_effect = self.start

    def start(self, resource, action, *ids, timeout):
        self.assertEqual((resource, action, timeout), ("container", "start", 30))
        for container in self.containers.values():
            if container["Id"] in ids:
                container["State"] = {"Status": "running", "Running": True}
        return "\n".join(ids).encode("ascii")

    def run_start(self):
        with patch("start_candidate.verified_staged_roles", return_value=self.containers):
            with patch("start_candidate.verify_role_config"):
                with redirect_stderr(io.StringIO()):
                    return start_candidate(self.docker, self.plan, {}, {}, {}, self.expected)

    def test_starts_exact_id_batches_with_one_pinned_checkpoint(self):
        self.docker.wait_for_shared_momentum.return_value = (self.checkpoint, dict.fromkeys(ROLES, 2))
        result = self.run_start()
        self.assertEqual(result["common_momentum"], self.checkpoint)
        starts = [call.args[2:] for call in self.docker.call.call_args_list]
        self.assertEqual(starts, [tuple(self.containers[role]["Id"] for role in group) for group in SEQUENTIAL_GROUPS])
        checkpoints = [call.kwargs["selected"] for call in self.docker.wait_for_shared_momentum.call_args_list]
        self.assertEqual(checkpoints, [None, self.checkpoint, self.checkpoint, self.checkpoint])

    def test_stops_before_later_pillars_when_relay_checkpoint_differs(self):
        self.docker.wait_for_shared_momentum.side_effect = [
            (self.checkpoint, {"pillar": 2}), Refused("Selected pillar momentum changed"),
        ]
        with self.assertRaisesRegex(Refused, "momentum changed"):
            self.run_start()
        self.assertEqual(self.docker.call.call_count, 2)
        self.assertEqual(self.containers["pillar2"]["State"]["Status"], "created")
        self.assertEqual(self.containers["pillar3"]["State"]["Status"], "created")

    def test_planning_refuses_before_a_previously_started_role(self):
        self.containers["pillar"]["State"]["StartedAt"] = "2026-01-01T00:00:00Z"
        with self.assertRaisesRegex(Refused, "all original roles in the created state"):
            start_batches(self.containers, self.expected)
        self.docker.call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
