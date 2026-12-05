import json
import unittest
from unittest.mock import Mock

from plan_candidate import NETWORK_PREFIX, candidate_plan, require_available_subnet
from runner import Docker, REVISION, ROLES, TREE, Refused


class CandidatePlanTests(unittest.TestCase):
    def setUp(self):
        self.image = {
            "schema": "ptlc-rc3-derived-local-image-v1",
            "source_revision": REVISION,
            "source_tree": TREE,
            "image_id": "sha256:" + "1" * 64,
            "base_diff_ids": ["sha256:" + "2" * 64],
            "result_layer_diff_id": "sha256:" + "3" * 64,
            "genesis_sha256": "4" * 64,
            "candidate_genesis_momentum": "5" * 64,
            "candidate_chain_id": 69138001,
            "probe_started": False,
            "probe_removed": True,
        }
        self.genesis = {
            "source_revision": REVISION,
            "source_tree": TREE,
            "candidate_genesis_sha256": self.image["genesis_sha256"],
            "candidate_genesis_momentum": self.image["candidate_genesis_momentum"],
            "candidate_chain_id": self.image["candidate_chain_id"],
        }

    def test_plan_selects_immutable_image_and_remaps_libp2p_addresses(self):
        docker = Mock(spec=Docker)
        docker.project = "ptlc-rc3-candidate-test"
        docker.call.side_effect = [
            json.dumps([{
                "Id": self.image["image_id"], "Os": "linux", "Architecture": "arm64",
                "RootFS": {"Layers": [*self.image["base_diff_ids"], self.image["result_layer_diff_id"]]},
                "Config": {
                    "Entrypoint": ["/entrypoint.sh"],
                    "Labels": {
                        "org.opencontainers.image.revision": REVISION,
                        "org.zenon.source-tree": TREE,
                        "org.zenon.ptlc.genesis-sha256": self.image["genesis_sha256"],
                    },
                },
            }]).encode(),
            b"",
        ]

        def effective(plan):
            return {**plan, "services": {
                role: {**service, "mem_limit": str(512 * 1024 * 1024)}
                for role, service in plan["services"].items()
            }}

        docker.inspect_model.side_effect = effective
        result = candidate_plan(docker, self.image, self.genesis)
        docker.require_empty_project.assert_called_once_with()
        docker.start_roles.assert_not_called()
        self.assertEqual(result["runtime"], "NOT_RUN")
        self.assertEqual(result["action_permission"], "none")
        for role, service in result["compose_model"]["services"].items():
            self.assertEqual(service["image"], self.image["image_id"])
            self.assertEqual(service["networks"]["devnet"]["ipv4_address"], f"{NETWORK_PREFIX}{ROLES[role]}")
            self.assertIn(NETWORK_PREFIX, service["entrypoint"][2])

    def test_subnet_check_refuses_an_overlapping_network(self):
        docker = Mock(spec=Docker)
        network = "9" * 64
        docker.call.side_effect = [network.encode(), json.dumps([{
            "Id": network, "IPAM": {"Config": [{"Subnet": "192.168.0.0/16"}]},
        }]).encode()]
        with self.assertRaisesRegex(Refused, "subnet overlaps"):
            require_available_subnet(docker)


if __name__ == "__main__":
    unittest.main()
