import hashlib
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO, TextIOWrapper
from pathlib import Path
from unittest.mock import Mock, call, patch

from capture_candidate_page import capture as capture_candidate, capture_planned_page, main as capture_command
from capture_page import MAX_U64, PTLC_CONTRACT, checked_request
from plan_archive_capture import plan_candidate, plan_pages
from runner import Docker, ROLES, Refused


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
        with self.assertRaisesRegex(Refused, "checkpoint differs"):
            plan_pages(read, momentum(1), momentum(130), 17)
        read.assert_called_once_with(1)
        values = [1, 130, 65, 129, 1, 66]
        read.side_effect = [momentum(height)["hash"] for height in values]
        with self.assertRaisesRegex(Refused, "checkpoint changed"):
            plan_pages(read, momentum(1), momentum(130), 17)

    def test_refuses_invalid_interval_or_id_before_sampling(self):
        read = Mock()
        with self.assertRaisesRegex(Refused, "interval exceeds"):
            plan_pages(read, momentum(1), momentum(1026), 1)
        with self.assertRaisesRegex(Refused, "IDs exceed"):
            plan_pages(read, momentum(1), momentum(66), MAX_U64 - 2)
        read.assert_not_called()

    def save_observation(self, changes=None):
        config = {"compose_plan_sha256": "b" * 64, "image_id": "sha256:" + "c" * 64,
                  "candidate_chain_id": 619, "genesis_momentum": momentum(1)["hash"]}
        observed = {"schema": "ptlc-rc3-candidate-observation-v1", "runtime": "READ_ONLY_OBSERVED",
                    "action_permission": "none", "image_id": config["image_id"], "chain_id": 619,
                    "genesis_momentum": config["genesis_momentum"],
                    "compose_plan_sha256": config["compose_plan_sha256"],
                    "roles": dict.fromkeys(ROLES, "running"),
                    "reported_ptlc_spork": {role: {"status": "SCHEDULED" if height == 1 else "REPORTED_ACTIVE",
                                                   "frontier": momentum(height), "activated": True,
                                                   "enforcement_height": 2}
                                            for role, height in zip(ROLES, (1, 28, 130, 65, 28))}}
        if changes is not None:
            changes(observed)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "observation.json"
        original = json.dumps(observed).encode("ascii")
        path.write_bytes(original)
        return config, {"path": path, "sha256": hashlib.sha256(original).hexdigest()}

    def test_observation_selects_same_end_for_both_pinned_capture_roles(self):
        config, observation = self.save_observation()
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = lambda target, height: momentum(height)["hash"]
        with patch("plan_archive_capture.verify_capture_source", side_effect=[CONTAINER, "d" * 64]):
            plans = [plan_candidate(docker, config, {}, {}, {}, {}, role, momentum(1), None, request_id,
                                    observation=observation)
                     for role, request_id in (("rpc", 1), ("observer", 17))]
        self.assertEqual([plan["end"] for plan in plans], [momentum(130)] * 2)
        self.assertEqual([plan["observation_sha256"] for plan in plans], [observation["sha256"]] * 2)
        self.assertEqual([plan["compose_plan_sha256"] for plan in plans], [config["compose_plan_sha256"]] * 2)
        self.assertNotEqual(plans[0]["source_id"], plans[1]["source_id"])
        self.assertEqual([page["end"] for page in plans[0]["pages"]], [momentum(h) for h in (65, 129, 130)])
        heights = (1, 130, 28, 65, 129, 1, 28, 65, 129, 130)
        self.assertEqual(docker.momentum_hash.call_args_list,
                         [call(target, h) for target in (CONTAINER, "d" * 64) for h in heights])

    def test_account_reads_use_the_observed_archive_end_and_exact_container(self):
        config, observation = self.save_observation()
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = lambda target, height: momentum(height)["hash"]
        with patch("plan_archive_capture.verify_capture_source", return_value=CONTAINER):
            plan = plan_candidate(docker, config, {}, {}, {}, {}, "rpc", momentum(1), None, 17,
                                  observation=observation)
        block = "e" * 64

        def packet(fields):
            return json.dumps({"jsonrpc": "2.0", "id": 22, **fields}, indent=2).encode("ascii") + b"\n"

        by_hash = packet({"method": "ledger.getAccountBlockByHash", "params": [block]})
        by_range = packet({"method": "ledger.getAccountBlocksByHeight", "params": [PTLC_CONTRACT, 1, 1]})
        first = {"address": PTLC_CONTRACT, "height": 1, "hash": block, "previousHash": "0" * 64}
        cases = ((by_hash, {"hash": block}, {}),
                 (by_range, {"count": 1, "list": [first]}, {"account_previous_hash": "0" * 64, "end_hash": block}))
        frontier = plan["end"]
        running = {"Id": CONTAINER, "State": {"Status": "running", "Running": True}}
        with patch("capture_candidate_page.verified_staged_roles", return_value={"rpc": running}), \
                patch("capture_candidate_page.verify_role_config"):
            for request, result, options in cases:
                with self.subTest(options=options):
                    docker.reset_mock()
                    raw = packet({"result": result})
                    docker.rpc_bytes.return_value = raw
                    found = capture_candidate(docker, config, {}, {}, {}, {"rpc": "8" * 64}, "rpc",
                                              frontier["hash"], request, account_anchor_height=frontier["height"],
                                              account_archive_plan=plan, **options)
                    self.assertEqual(found, raw)
                    docker.rpc_bytes.assert_called_once_with(CONTAINER, request.decode("ascii"))
                    self.assertEqual(docker.momentum_hash.call_args_list,
                                     [call(CONTAINER, height) for height in (1, 130, 130)])

            for field, value, error in (("source_id", "9" * 64, "source differs"),
                                        ("observation_sha256", None, "observation-derived"),
                                        ("end", momentum(129), "selected archive end"),
                                        ("role", "observer", "selected candidate")):
                with self.subTest(field=field):
                    docker.reset_mock()
                    with self.assertRaisesRegex(Refused, error):
                        capture_candidate(docker, config, {}, {}, {}, {}, "rpc", frontier["hash"], by_hash,
                                          account_anchor_height=frontier["height"],
                                          account_archive_plan={**plan, field: value})
                    docker.rpc_bytes.assert_not_called()

            docker.momentum_hash.side_effect = [momentum(1)["hash"], frontier["hash"], momentum(129)["hash"]]
            docker.rpc_bytes.return_value = packet({"result": {"hash": block}})
            with self.assertRaisesRegex(Refused, "historical anchor changed"):
                capture_candidate(docker, config, {}, {}, {}, {"rpc": "8" * 64}, "rpc", frontier["hash"],
                                  by_hash, account_anchor_height=frontier["height"], account_archive_plan=plan)

    def test_account_command_emits_original_reply_and_separate_capture_receipt(self):
        config, observation = self.save_observation()
        config.update(project="ptlc-rc3-test", compose_model={})
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = lambda target, height: momentum(height)["hash"]
        with patch("plan_archive_capture.verify_capture_source", return_value=CONTAINER):
            plan = plan_candidate(docker, config, {}, {}, {}, {}, "rpc", momentum(1), None, 17,
                                  observation=observation)
        root = observation["path"].parent
        plan_path = root / "archive-plan.json"
        plan_bytes = json.dumps(plan, indent=2).encode("ascii") + b"\n"
        plan_path.write_bytes(plan_bytes)
        plan_sha = hashlib.sha256(plan_bytes).hexdigest()
        request = root / "account-request.json"
        wire = json.dumps({"jsonrpc": "2.0", "id": 61, "method": "ledger.getAccountBlockByHash",
                           "params": ["e" * 64]}, indent=2).encode("ascii") + b"\n"
        request.write_bytes(wire)
        original = json.dumps({"jsonrpc": "2.0", "id": 61, "result": {"hash": "e" * 64}},
                              indent=2).encode("ascii") + b"\n"
        docker.rpc_bytes.return_value = original
        running = {"Id": CONTAINER, "State": {"Status": "running", "Running": True}}
        arguments = ["capture_candidate_page.py", "--plan", "candidate.json", "--staged", "staged.json",
                     "--socket", "synthetic-socket", "--role", "rpc", "--request", str(request),
                     "--account-anchor-height", str(plan["end"]["height"]), "--anchor-hash", plan["end"]["hash"],
                     "--account-archive-plan", str(plan_path), "--account-archive-plan-sha256", plan_sha,
                     "--emit-account-receipt"]
        reply, metadata = TextIOWrapper(BytesIO()), StringIO()
        with patch.object(sys, "argv", arguments), redirect_stdout(reply), redirect_stderr(metadata), \
                patch("capture_candidate_page.read_plan", return_value=config), \
                patch("capture_candidate_page.read_staged", return_value={}), \
                patch("capture_candidate_page.read_record", return_value={"expected_role_config_sha256": {"rpc": "8" * 64}}), \
                patch("capture_candidate_page.Docker", return_value=docker), \
                patch("capture_candidate_page.verified_staged_roles", return_value={"rpc": running}), \
                patch("capture_candidate_page.verify_role_config"):
            capture_command()
        self.assertEqual(reply.buffer.getvalue(), original)
        self.assertEqual(json.loads(metadata.getvalue()), {
            "schema": "ptlc-rc3-account-capture-receipt-v1", "action_permission": "none",
            "archive_plan_sha256": plan_sha, "source_id": plan["source_id"], "archive_end": plan["end"],
            "exchange_sha256": {"request": hashlib.sha256(wire).hexdigest(),
                                "reply": hashlib.sha256(original).hexdigest()},
        })

    def test_refuses_observation_that_cannot_select_history_before_using_docker(self):
        def disagree(observed):
            observed["reported_ptlc_spork"]["observer"]["frontier"]["hash"] = "e" * 64

        cases = [
            (lambda observed: observed.update(runtime="NOT_STARTED"), "selected running candidate"),
            (lambda observed: observed.update(chain_id=620), "selected running candidate"),
            (lambda observed: observed["roles"].pop("rpc"), "all running candidate roles"),
            (lambda observed: observed["reported_ptlc_spork"]["rpc"].update(status="FRONTIER_CHANGED"),
             "unstable frontier"),
            (disagree, "disagree at the same height"),
        ]
        docker = Mock(spec=Docker)
        with patch("plan_archive_capture.verify_capture_source") as verify:
            for update, error in cases:
                config, observation = self.save_observation(update)
                with self.subTest(error=error), self.assertRaisesRegex(Refused, error):
                    plan_candidate(docker, config, {}, {}, {}, {}, "rpc", momentum(1), None, 1,
                                   observation=observation)
            config, observation = self.save_observation()
            observation["sha256"] = "b" * 64
            with self.assertRaisesRegex(Refused, "digest differs"):
                plan_candidate(docker, config, {}, {}, {}, {}, "rpc", momentum(1), None, 1, observation=observation)
            verify.assert_not_called()
        self.assertEqual(docker.mock_calls, [])

    def test_refuses_when_a_nonboundary_observed_frontier_changes_during_planning(self):
        config, observation = self.save_observation()
        docker = Mock(spec=Docker)
        expected = [momentum(h)["hash"] for h in (1, 130, 28, 65, 129, 1, 28)]
        expected[-1] = "b" * 64
        docker.momentum_hash.side_effect = expected
        with patch("plan_archive_capture.verify_capture_source", return_value=CONTAINER):
            with self.assertRaisesRegex(Refused, "checkpoint changed"):
                plan_candidate(docker, config, {}, {}, {}, {}, "rpc", momentum(1), None, 1, observation=observation)
        self.assertEqual(docker.momentum_hash.call_args_list[-1], call(CONTAINER, 28))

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
