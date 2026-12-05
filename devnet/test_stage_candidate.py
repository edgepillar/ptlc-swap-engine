import copy
import unittest
from unittest.mock import Mock, patch

from runner import Docker, Refused, model
from stage_candidate import GENESIS_DATA, MEMORY_LIMIT_BYTES, TMPFS, create_staged, verify_container


class StageCandidateTests(unittest.TestCase):
    def setUp(self):
        self.project = "ptlc-rc3-candidate-test"
        self.network = self.project + "_devnet"
        self.image = "sha256:" + "1" * 64
        self.model = model("libp2p", image=self.image, network_prefix="192.168.244.")
        self.planned = self.model["services"]["pillar"]
        self.container = {
            "Image": self.image,
            "State": {"Status": "created", "Running": False, "StartedAt": "0001-01-01T00:00:00Z"},
            "Config": {
                "Entrypoint": [arg.replace("$$", "$") for arg in self.planned["entrypoint"]],
                "Env": ["ZNND_ROLE=pillar"],
                "Labels": {"com.docker.compose.project": self.project, "com.docker.compose.service": "pillar"},
            },
            "HostConfig": {
                "PortBindings": {}, "PublishAllPorts": False, "Privileged": False, "Binds": [],
                "Tmpfs": {GENESIS_DATA: TMPFS}, "Memory": MEMORY_LIMIT_BYTES,
                "RestartPolicy": {"Name": "no"},
                "SecurityOpt": self.planned["security_opt"], "NetworkMode": self.network,
            },
            "Mounts": [],
            "NetworkSettings": {"Networks": {self.network: {"IPAMConfig": {"IPv4Address": "192.168.244.10"}}}},
        }

    def test_create_uses_only_the_approved_compose_operation(self):
        docker = Mock(spec=Docker)
        docker.command = ["docker"]
        docker.project = self.project
        docker.environment = {}
        plan = {"compose_model": self.model}
        with patch("stage_candidate.candidate_plan", return_value=plan), patch("stage_candidate.subprocess.run") as run:
            run.return_value.returncode = 0
            self.assertEqual(create_staged(docker, plan, {}, {}), 0)
            self.assertEqual(run.call_args.args[0][-6:], ["-", "create", "--no-build", "--no-recreate", "--pull", "never"])
        with patch("stage_candidate.candidate_plan", return_value={}), patch("stage_candidate.subprocess.run") as run:
            with self.assertRaises(Refused):
                create_staged(docker, plan, {}, {})
            run.assert_not_called()

    def test_staged_verification_refuses_prior_start_port_binding_or_persistent_mount(self):
        verify_container(self.container, self.project, "pillar", self.network, self.planned, self.image)
        started = copy.deepcopy(self.container)
        started["State"]["StartedAt"] = "2026-01-01T00:00:00Z"
        port = copy.deepcopy(self.container)
        port["HostConfig"]["PortBindings"] = {"35997/tcp": [{}]}
        mounted = copy.deepcopy(self.container)
        mounted["Mounts"] = [{"Type": "volume", "Destination": GENESIS_DATA}]
        for candidate in (started, port, mounted):
            with self.subTest(candidate=candidate["State"]), self.assertRaises(Refused):
                verify_container(candidate, self.project, "pillar", self.network, self.planned, self.image)


if __name__ == "__main__":
    unittest.main()
