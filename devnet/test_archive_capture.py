import json
import unittest
from unittest.mock import Mock, call, patch

from capture_candidate_page import capture as candidate_capture
from capture_page import (PTLC_CONTRACT, capture, capture_account, checked_account_request,
                          checked_ptlc_account_page, checked_request, check_page)
from runner import Docker, Refused


ANCHOR = "1" * 64
GENESIS = "2" * 64
IMAGE = "sha256:" + "3" * 64
END = "4" * 64
CONTAINER = "b" * 64
REQUEST = b'{"jsonrpc": "2.0", "id": 17, "method": "ledger.getMomentumsByHeight", "params": [12, 1]}\n'
REPLY = json.dumps({"jsonrpc": "2.0", "id": 17, "result": {
    "count": 40, "list": [{"height": 12, "previousHash": ANCHOR, "hash": END}],
}}, indent=2).encode("ascii") + b"\n"
ACCOUNT_HASH = "5" * 64
ACCOUNT_REQUEST = json.dumps({"jsonrpc": "2.0", "id": 18, "method": "ledger.getAccountBlockByHash",
                              "params": [ACCOUNT_HASH]}, indent=2).encode("ascii") + b"\n"
ACCOUNT_REPLY = json.dumps({"jsonrpc": "2.0", "id": 18,
                            "result": {"hash": ACCOUNT_HASH}}, indent=2).encode("ascii") + b"\n"
CONTRACT_PREVIOUS = "6" * 64
CONTRACT_FIRST = "7" * 64
CONTRACT_END = "8" * 64
CONTRACT_REQUEST = json.dumps({"jsonrpc": "2.0", "id": 19, "method": "ledger.getAccountBlocksByHeight",
                              "params": [PTLC_CONTRACT, 9, 2]}, indent=2).encode("ascii") + b"\n"
CONTRACT_ROWS = [
    {"address": PTLC_CONTRACT, "height": 9, "previousHash": CONTRACT_PREVIOUS, "hash": CONTRACT_FIRST},
    {"address": PTLC_CONTRACT, "height": 10, "previousHash": CONTRACT_FIRST, "hash": CONTRACT_END,
     "blockType": 5, "fromBlockHash": ACCOUNT_HASH},
]


def contract_reply(rows=CONTRACT_ROWS):
    return json.dumps({"jsonrpc": "2.0", "id": 19, "result": {"count": 11, "list": rows}},
                      indent=2).encode("ascii") + b"\n"


class ArchiveCaptureTests(unittest.TestCase):
    def test_capture_retains_request_and_reply_bytes(self):
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = [GENESIS, ANCHOR, END, ANCHOR, END]
        docker.rpc_bytes.return_value = REPLY
        self.assertEqual(capture(docker, "rpc", IMAGE, GENESIS, ANCHOR, REQUEST), REPLY)
        docker.verify_internal_network.assert_called_once_with()
        docker.verify_running_roles.assert_called_once_with(IMAGE, ("rpc",))
        docker.rpc_bytes.assert_called_once_with("rpc", REQUEST.decode("ascii"))
        self.assertEqual(docker.momentum_hash.call_args_list,
                         [call("rpc", height) for height in (1, 11, 12, 11, 12)])

    def test_capture_refuses_a_changed_anchor_before_sending_the_page_request(self):
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = [GENESIS, "f" * 64]
        with self.assertRaisesRegex(Refused, "anchor differs"):
            capture(docker, "rpc", IMAGE, GENESIS, ANCHOR, REQUEST)
        docker.rpc_bytes.assert_not_called()

    def test_capture_refuses_end_pin_mismatch_and_changes_during_the_read(self):
        changed = "7" * 64
        for hashes, reply, queries, reason in (
            ([GENESIS, ANCHOR, changed], REPLY, 0, "historical end differs"),
            ([GENESIS, ANCHOR, END], REPLY.replace(END.encode("ascii"), changed.encode("ascii")),
             1, "reply does not match the selected end"),
            ([GENESIS, ANCHOR, END, changed], REPLY, 1, "historical anchor changed"),
            ([GENESIS, ANCHOR, END, ANCHOR, changed], REPLY, 1, "historical end changed"),
        ):
            with self.subTest(reason=reason):
                docker = Mock(spec=Docker)
                docker.momentum_hash.side_effect = hashes
                docker.rpc_bytes.return_value = reply
                with self.assertRaisesRegex(Refused, reason):
                    capture(docker, "rpc", IMAGE, GENESIS, ANCHOR, REQUEST, end_hash=END)
                self.assertEqual(docker.rpc_bytes.call_count, queries)

    def test_request_only_allows_an_unambiguous_bounded_momentum_read(self):
        for payload in (
            REQUEST.replace(b"ledger.getMomentumsByHeight", b"ledger.getFrontierMomentum"),
            REQUEST.replace(b'"id": 17', b'"id": 18, "id": 17'),
            REQUEST.replace(b"[12, 1]", b"[12, 65]"),
        ):
            with self.subTest(payload=payload), self.assertRaises(Refused):
                checked_request(payload)

    def test_page_refuses_wrong_id_truncation_and_another_branch(self):
        for packet in (
            REPLY.replace(b'"id": 17', b'"id": 18'),
            b'{"jsonrpc":"2.0","id":17,"result":{"count":40,"list":[]}}',
            REPLY.replace(ANCHOR.encode("ascii"), b"5" * 64),
        ):
            with self.subTest(packet=packet), self.assertRaises(Refused):
                check_page(packet, 17, 12, 1, ANCHOR)

    def test_account_capture_retains_exact_bytes_and_rechecks_the_anchor(self):
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = [GENESIS, ANCHOR, ANCHOR]
        docker.rpc_bytes.return_value = ACCOUNT_REPLY
        self.assertEqual(capture_account(docker, "rpc", IMAGE, GENESIS, 11, ANCHOR, ACCOUNT_REQUEST),
                         ACCOUNT_REPLY)
        docker.rpc_bytes.assert_called_once_with("rpc", ACCOUNT_REQUEST.decode("ascii"))
        self.assertEqual([args for args, _ in docker.momentum_hash.call_args_list],
                         [("rpc", 1), ("rpc", 11), ("rpc", 11)])

    def test_account_capture_refuses_another_reply_or_a_changed_anchor(self):
        for packet, after in (
            (ACCOUNT_REPLY.replace(ACCOUNT_HASH.encode("ascii"), b"6" * 64), ANCHOR),
            (ACCOUNT_REPLY.replace(b'"id": 18', b'"id": 17'), ANCHOR),
            (b'{"jsonrpc":"2.0","id":18,"result":null}', ANCHOR),
            (ACCOUNT_REPLY, "6" * 64),
        ):
            docker = Mock(spec=Docker)
            docker.momentum_hash.side_effect = [GENESIS, ANCHOR, after]
            docker.rpc_bytes.return_value = packet
            with self.subTest(packet=packet, after=after), self.assertRaises(Refused):
                capture_account(docker, "rpc", IMAGE, GENESIS, 11, ANCHOR, ACCOUNT_REQUEST)

    def test_account_request_has_one_unambiguous_nonzero_hash(self):
        for payload in (
            REQUEST,
            ACCOUNT_REQUEST.replace(b'"id": 18', b'"id": 17, "id": 18'),
            ACCOUNT_REQUEST.replace(ACCOUNT_HASH.encode("ascii"), b"0" * 64),
        ):
            with self.subTest(payload=payload), self.assertRaises(Refused):
                checked_account_request(payload)

    def test_candidate_capture_checks_the_running_role_and_selected_anchor(self):
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = [GENESIS, ANCHOR, END, ANCHOR, END]
        docker.rpc_bytes.return_value = REPLY
        role = {"Id": CONTAINER, "State": {"Status": "created", "Running": False}}
        with patch("capture_candidate_page.verified_staged_roles", return_value={"pillar": role}):
            with patch("capture_candidate_page.verify_role_config") as verify_config:
                args = (docker, {"genesis_momentum": GENESIS}, {}, {}, {}, {"pillar": "6" * 64},
                        "pillar", ANCHOR, REQUEST)
                with self.assertRaisesRegex(Refused, "role is not running"):
                    candidate_capture(*args)
                docker.rpc_bytes.assert_not_called()
                role["State"] = {"Status": "running", "Running": True}
                self.assertEqual(candidate_capture(*args, end_hash=END), REPLY)
                verify_config.assert_called_once_with(docker, CONTAINER, "6" * 64)
                docker.rpc_bytes.assert_called_once_with(CONTAINER, REQUEST.decode("ascii"))
                self.assertEqual(docker.momentum_hash.call_args_list,
                                 [call(CONTAINER, height) for height in (1, 11, 12, 11, 12)])

    def test_candidate_account_capture_pins_the_container_and_rechecks_the_anchor(self):
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = [GENESIS, ANCHOR, ANCHOR]
        docker.rpc_bytes.return_value = ACCOUNT_REPLY
        role = {"Id": CONTAINER, "State": {"Status": "running", "Running": True}}
        with patch("capture_candidate_page.verified_staged_roles", return_value={"pillar": role}):
            with patch("capture_candidate_page.verify_role_config") as verify_config:
                raw = candidate_capture(docker, {"genesis_momentum": GENESIS}, {}, {}, {},
                                        {"pillar": "6" * 64}, "pillar", ANCHOR, ACCOUNT_REQUEST,
                                        account_anchor_height=11)
        self.assertEqual(raw, ACCOUNT_REPLY)
        verify_config.assert_called_once_with(docker, CONTAINER, "6" * 64)
        docker.rpc_bytes.assert_called_once_with(CONTAINER, ACCOUNT_REQUEST.decode("ascii"))
        self.assertEqual(docker.momentum_hash.call_args_list,
                         [call(CONTAINER, 1), call(CONTAINER, 11), call(CONTAINER, 11)])

    def test_candidate_account_capture_refuses_changed_anchors_and_wrong_genesis(self):
        role = {"Id": CONTAINER, "State": {"Status": "running", "Running": True}}
        for hashes, queries, reason in (
            (["7" * 64], 0, "genesis differs"),
            ([GENESIS, "7" * 64], 0, "anchor differs"),
            ([GENESIS, ANCHOR, "7" * 64], 1, "anchor changed"),
        ):
            with self.subTest(reason=reason):
                docker = Mock(spec=Docker)
                docker.momentum_hash.side_effect = hashes
                docker.rpc_bytes.return_value = ACCOUNT_REPLY
                with patch("capture_candidate_page.verified_staged_roles", return_value={"pillar": role}):
                    with patch("capture_candidate_page.verify_role_config"), self.assertRaisesRegex(Refused, reason):
                        candidate_capture(docker, {"genesis_momentum": GENESIS}, {}, {}, {},
                                          {"pillar": "6" * 64}, "pillar", ANCHOR, ACCOUNT_REQUEST,
                                          account_anchor_height=11)
                self.assertEqual(docker.rpc_bytes.call_count, queries)

    def test_invalid_candidate_account_selections_are_refused_before_inspection(self):
        for height, request in ((False, ACCOUNT_REQUEST), (0, ACCOUNT_REQUEST), (11, REQUEST)):
            with self.subTest(height=height, request=request):
                docker = Mock(spec=Docker)
                with patch("capture_candidate_page.verified_staged_roles") as inspect:
                    with self.assertRaises(Refused):
                        candidate_capture(docker, {}, {}, {}, {}, {}, "pillar", ANCHOR, request,
                                          account_anchor_height=height)
                    inspect.assert_not_called()

    def test_candidate_account_capture_refuses_a_page_end_before_inspection(self):
        with patch("capture_candidate_page.verified_staged_roles") as inspect:
            with self.assertRaisesRegex(Refused, "no page end"):
                candidate_capture(Mock(spec=Docker), {}, {}, {}, {}, {}, "pillar", ANCHOR,
                                  ACCOUNT_REQUEST, account_anchor_height=11, end_hash=END)
        inspect.assert_not_called()

    def test_candidate_ptlc_account_page_retains_exact_reply_from_the_pinned_role(self):
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = [GENESIS, ANCHOR, ANCHOR]
        docker.rpc_bytes.return_value = contract_reply()
        role = {"Id": CONTAINER, "State": {"Status": "running", "Running": True}}
        with patch("capture_candidate_page.verified_staged_roles", return_value={"pillar": role}):
            with patch("capture_candidate_page.verify_role_config") as verify_config:
                found = candidate_capture(docker, {"genesis_momentum": GENESIS}, {}, {}, {},
                                          {"pillar": "6" * 64}, "pillar", ANCHOR, CONTRACT_REQUEST,
                                          account_anchor_height=11, account_previous_hash=CONTRACT_PREVIOUS,
                                          end_hash=CONTRACT_END)
        self.assertEqual(found, contract_reply())
        verify_config.assert_called_once_with(docker, CONTAINER, "6" * 64)
        docker.rpc_bytes.assert_called_once_with(CONTAINER, CONTRACT_REQUEST.decode("ascii"))
        self.assertEqual(docker.momentum_hash.call_args_list,
                         [call(CONTAINER, height) for height in (1, 11, 11)])

    def test_ptlc_account_range_selection_refuses_bad_bounds_before_inspection(self):
        for request, previous, end, height in (
            (CONTRACT_REQUEST.replace(PTLC_CONTRACT.encode(), b"another-account"), CONTRACT_PREVIOUS, CONTRACT_END, 11),
            (CONTRACT_REQUEST.replace(b"    2\n", b"    17\n"), CONTRACT_PREVIOUS, CONTRACT_END, 11),
            (CONTRACT_REQUEST, "0" * 64, CONTRACT_END, 11),
            (CONTRACT_REQUEST, CONTRACT_PREVIOUS, None, 11),
            (CONTRACT_REQUEST, CONTRACT_PREVIOUS, CONTRACT_END, None),
            (ACCOUNT_REQUEST, CONTRACT_PREVIOUS, CONTRACT_END, 11),
        ):
            with self.subTest(request=request, previous=previous, end=end, height=height):
                with patch("capture_candidate_page.verified_staged_roles") as inspect:
                    with self.assertRaises(Refused):
                        candidate_capture(Mock(spec=Docker), {}, {}, {}, {}, {}, "pillar", ANCHOR, request,
                                          account_anchor_height=height, account_previous_hash=previous, end_hash=end)
                    inspect.assert_not_called()
        genesis_request = CONTRACT_REQUEST.replace(b"    9,", b"    1,")
        self.assertEqual(checked_ptlc_account_page(genesis_request, "0" * 64, CONTRACT_END), (19, 1, 2))

    def test_candidate_ptlc_account_page_refuses_truncation_and_wrong_account_history(self):
        role = {"Id": CONTAINER, "State": {"Status": "running", "Running": True}}
        for rows, after, reason in (
            (CONTRACT_ROWS[:1], ANCHOR, "does not cover the selected interval"),
            ([{**CONTRACT_ROWS[0], "address": "another-account"}, CONTRACT_ROWS[1]], ANCHOR, "another account"),
            ([CONTRACT_ROWS[0], {**CONTRACT_ROWS[1], "previousHash": "a" * 64}], ANCHOR, "extend the selected anchor"),
            ([CONTRACT_ROWS[0], {**CONTRACT_ROWS[1], "hash": "a" * 64}], ANCHOR, "selected account end"),
            (CONTRACT_ROWS, "a" * 64, "historical anchor changed"),
        ):
            with self.subTest(reason=reason):
                docker = Mock(spec=Docker)
                docker.momentum_hash.side_effect = [GENESIS, ANCHOR, after]
                docker.rpc_bytes.return_value = contract_reply(rows)
                with patch("capture_candidate_page.verified_staged_roles", return_value={"pillar": role}):
                    with patch("capture_candidate_page.verify_role_config"), self.assertRaisesRegex(Refused, reason):
                        candidate_capture(docker, {"genesis_momentum": GENESIS}, {}, {}, {}, {"pillar": "6" * 64},
                                          "pillar", ANCHOR, CONTRACT_REQUEST, account_anchor_height=11,
                                          account_previous_hash=CONTRACT_PREVIOUS, end_hash=CONTRACT_END)

    def test_exact_container_rpc_does_not_resolve_a_compose_role(self):
        docker = Docker("ptlc-rc3-test")
        with patch.object(docker, "compose") as compose, patch.object(docker, "call") as run:
            run.return_value = ACCOUNT_REPLY
            self.assertEqual(docker.rpc_bytes(CONTAINER, ACCOUNT_REQUEST.decode("ascii")), ACCOUNT_REPLY)
            with self.assertRaisesRegex(Refused, "full local container ID"):
                docker.rpc_bytes(CONTAINER[:12], ACCOUNT_REQUEST.decode("ascii"))
        compose.assert_not_called()
        run.assert_called_once_with(
            "container", "exec", CONTAINER, "wget", "-qO-", "-T", "4",
            "--post-data", ACCOUNT_REQUEST.decode("ascii"), "--header", "Content-Type: application/json",
            "http://127.0.0.1:35997", timeout=10)


if __name__ == "__main__":
    unittest.main()
