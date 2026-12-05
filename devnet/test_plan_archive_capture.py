import hashlib
import json
import unittest
from unittest.mock import Mock, call, patch

from capture_candidate_page import capture_planned_page
from capture_page import MAX_U64, checked_request
from plan_archive_capture import plan_candidate, plan_pages
from runner import Docker, Refused


CONTAINER = "a" * 64


def momentum(height):
    return {"height": height, "hash": f"{height:064x}"}


class PlanArchiveCaptureTests(unittest.TestCase):
    def test_partitions_the_exact_selected_range_and_pins_each_request(self):
        source = Mock(side_effect=lambda height: momentum(height)["hash"])
        pages = plan_pages(source, momentum(1), momentum(130), 17)
        requests = [page["request"].encode("ascii") for page in pages]
        self.assertEqual([checked_request(raw) for raw in requests], [(17, 2, 64), (18, 66, 64), (19, 130, 1)])
        self.assertEqual([page["request_sha256"] for page in pages],
                         [hashlib.sha256(raw).hexdigest() for raw in requests])
        self.assertEqual([page["anchor"] for page in pages], [momentum(h) for h in (1, 65, 129)])
        self.assertEqual([page["end"] for page in pages], [momentum(h) for h in (65, 129, 130)])
        self.assertEqual(source.call_args_list, [call(height) for height in (1, 130, 65, 129, 1, 65, 129, 130)])

    def test_rejects_mismatched_endpoint_or_unstable_middle_boundary(self):
        read = Mock(return_value=momentum(2)["hash"])
        with self.assertRaisesRegex(Refused, "endpoint differs"):
            plan_pages(read, momentum(1), momentum(130), 17)
        read.assert_called_once_with(1)
        values = [1, 130, 65, 129, 1, 66]
        read.side_effect = [momentum(height)["hash"] for height in values]
        with self.assertRaisesRegex(Refused, "boundary changed"):
            plan_pages(read, momentum(1), momentum(130), 17)

    def test_refuses_invalid_interval_or_id_before_sampling(self):
        read = Mock()
        with self.assertRaisesRegex(Refused, "interval exceeds"):
            plan_pages(read, momentum(1), momentum(1026), 1)
        with self.assertRaisesRegex(Refused, "IDs exceed"):
            plan_pages(read, momentum(1), momentum(66), MAX_U64 - 2)
        read.assert_not_called()

    def test_planned_capture_uses_the_exact_selected_container_and_bytes(self):
        config = {"compose_plan_sha256": "b" * 64, "image_id": "sha256:" + "c" * 64,
                  "candidate_chain_id": 619, "genesis_momentum": momentum(1)["hash"]}
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = lambda target, height: momentum(height)["hash"]
        with patch("plan_archive_capture.verify_capture_source", return_value=CONTAINER):
            plan = plan_candidate(docker, config, {}, {}, {}, {}, "rpc", momentum(1), momentum(3), 17)
        self.assertNotIn(CONTAINER, json.dumps(plan))
        docker.momentum_hash.reset_mock()
        response = json.dumps({"jsonrpc": "2.0", "id": 17, "result": {"count": 5, "list": [
            {**momentum(2), "previousHash": momentum(1)["hash"]},
            {**momentum(3), "previousHash": momentum(2)["hash"]},
        ]}}).encode("ascii") + b"\n"
        docker.rpc_bytes.return_value = response
        with patch("capture_candidate_page.verify_capture_source", return_value=CONTAINER) as verified:
            result = capture_planned_page(docker, config, {}, {}, {}, {}, "rpc", plan, 1)
            self.assertEqual(result, response)
            verified.assert_called_once()
        docker.rpc_bytes.assert_called_once_with(CONTAINER, plan["pages"][0]["request"])
        self.assertEqual(docker.momentum_hash.call_args_list, [call(CONTAINER, h) for h in (1, 3, 1, 3)])

        docker.rpc_bytes.reset_mock()
        with patch("capture_candidate_page.verify_capture_source", return_value="d" * 64):
            with self.assertRaisesRegex(Refused, "capture source differs"):
                capture_planned_page(docker, config, {}, {}, {}, {}, "rpc", plan, 1)
        docker.rpc_bytes.assert_not_called()

        plan["pages"][0]["request"] += " "
        with patch("capture_candidate_page.verify_capture_source") as verified:
            with self.assertRaisesRegex(Refused, "request differs"):
                capture_planned_page(docker, config, {}, {}, {}, {}, "rpc", plan, 1)
        verified.assert_not_called()


if __name__ == "__main__":
    unittest.main()
