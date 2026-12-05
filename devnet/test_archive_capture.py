import json
import unittest
from unittest.mock import Mock, patch

from capture_candidate_page import capture as candidate_capture
from capture_page import capture, capture_account, checked_account_request, checked_request, check_page
from runner import Docker, Refused


ANCHOR = "1" * 64
GENESIS = "2" * 64
IMAGE = "sha256:" + "3" * 64
REQUEST = b'{"jsonrpc": "2.0", "id": 17, "method": "ledger.getMomentumsByHeight", "params": [12, 1]}\n'
REPLY = json.dumps({"jsonrpc": "2.0", "id": 17, "result": {
    "count": 40, "list": [{"height": 12, "previousHash": ANCHOR, "hash": "4" * 64}],
}}, indent=2).encode("ascii") + b"\n"
ACCOUNT_HASH = "5" * 64
ACCOUNT_REQUEST = json.dumps({"jsonrpc": "2.0", "id": 18, "method": "ledger.getAccountBlockByHash",
                              "params": [ACCOUNT_HASH]}, indent=2).encode("ascii") + b"\n"
ACCOUNT_REPLY = json.dumps({"jsonrpc": "2.0", "id": 18,
                            "result": {"hash": ACCOUNT_HASH}}, indent=2).encode("ascii") + b"\n"


class ArchiveCaptureTests(unittest.TestCase):
    def test_capture_retains_request_and_reply_bytes(self):
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = [GENESIS, ANCHOR]
        docker.rpc_bytes.return_value = REPLY
        self.assertEqual(capture(docker, "rpc", IMAGE, GENESIS, ANCHOR, REQUEST), REPLY)
        docker.verify_internal_network.assert_called_once_with()
        docker.verify_running_roles.assert_called_once_with(IMAGE, ("rpc",))
        docker.rpc_bytes.assert_called_once_with("rpc", REQUEST.decode("ascii"))

    def test_capture_refuses_a_changed_anchor_before_sending_the_page_request(self):
        docker = Mock(spec=Docker)
        docker.momentum_hash.side_effect = [GENESIS, "f" * 64]
        with self.assertRaisesRegex(Refused, "anchor differs"):
            capture(docker, "rpc", IMAGE, GENESIS, ANCHOR, REQUEST)
        docker.rpc_bytes.assert_not_called()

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
        docker.momentum_hash.side_effect = [GENESIS, ANCHOR]
        docker.rpc_bytes.return_value = REPLY
        role = {"State": {"Status": "created", "Running": False}}
        with patch("capture_candidate_page.verified_staged_roles", return_value={"pillar": role}):
            with patch("capture_candidate_page.verify_role_config") as verify_config:
                args = (docker, {"genesis_momentum": GENESIS}, {}, {}, {}, {"pillar": "6" * 64},
                        "pillar", ANCHOR, REQUEST)
                with self.assertRaisesRegex(Refused, "role is not running"):
                    candidate_capture(*args)
                docker.rpc_bytes.assert_not_called()
                role["State"] = {"Status": "running", "Running": True}
                self.assertEqual(candidate_capture(*args), REPLY)
                verify_config.assert_called_once_with(docker, "pillar", "6" * 64)
                docker.rpc_bytes.assert_called_once_with("pillar", REQUEST.decode("ascii"))


if __name__ == "__main__":
    unittest.main()
