import base64
import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from capture_page import PTLC_CONTRACT
from runner import Refused
from submit_v1a_creates import (
    CHAIN_ID, TOKENS, address_bytes, encode, submit_pair, validate_pair, verify_inputs,
)


ACTORS = ("z1" + "q" * 38, "z1q" + "p" * 37)
ACK = {"height": 3, "hash": "a" * 64}


def create_pair():
    result = []
    for i, actor in enumerate(ACTORS):
        expiry = 1040 - i * 10
        data = (
            bytes.fromhex("22cec8ee") + expiry.to_bytes(32, "big") + (1).to_bytes(32, "big")
            + (128).to_bytes(32, "big") + bytes(12) + address_bytes(ACTORS[1 - i])
            + (32).to_bytes(32, "big") + bytes([i + 1]) * 32
        )
        result.append({
            "chainIdentifier": CHAIN_ID, "version": 1, "blockType": 2, "height": 2,
            "address": actor, "toAddress": PTLC_CONTRACT, "amount": "100000000",
            "tokenStandard": TOKENS[i], "difficulty": 0, "fusedPlasma": 100,
            "descendantBlocks": [], "nonce": "0" * 16, "fromBlockHash": "0" * 64,
            "hash": str(i + 1) * 64, "previousHash": str(i + 3) * 64,
            "data": base64.b64encode(data).decode(), "momentumAcknowledged": dict(ACK),
            "publicKey": base64.b64encode(bytes(32)).decode(),
            "signature": base64.b64encode(bytes(64)).decode(),
        })
    return result


class CreatePreflightTests(unittest.TestCase):
    def test_rejects_changed_chain_recipient_or_bootstrap_acknowledgment(self):
        original = create_pair()
        self.assertEqual(validate_pair(original, ACTORS), (ACK, [1040, 1030]))
        for field, value in (
            ("chainIdentifier", 1),
            ("data", original[1]["data"]),
            ("momentumAcknowledged", {"height": 2, "hash": ACK["hash"]}),
        ):
            with self.subTest(field=field):
                pair = copy.deepcopy(original)
                pair[0][field] = value
                with self.assertRaises(Refused):
                    validate_pair(pair, ACTORS)

    def test_two_role_preflight_rejects_changed_quotes_and_acknowledgment(self):
        pair = create_pair()
        changed_quote = False

        def request(target, method, params):
            if method == "ledger.getFrontierMomentum":
                return {"chainIdentifier": CHAIN_ID, "height": ACK["height"],
                        "hash": ACK["hash"], "timestamp": 1000}
            if method == "ledger.getUnconfirmedBlocksByAddress":
                return {"count": 0, "list": []}
            if method == "ledger.getFrontierAccountBlock":
                block = next(b for b in pair if b["address"] == params[0])
                return {"chainIdentifier": CHAIN_ID, "height": 1, "address": block["address"],
                        "hash": block["previousHash"]}
            self.assertEqual(method, "embedded.plasma.getRequiredPoWForAccountBlock")
            return {"requiredDifficulty": 0, "requiredFusedPlasma": 101 if changed_quote else 100,
                    "availablePlasma": 150}

        docker = Mock()
        docker.request.side_effect = request
        docker.momentum_hash.return_value = ACK["hash"]
        agreement = validate_pair(pair, ACTORS)
        self.assertEqual(verify_inputs(docker, ("rpc", "observer"), pair, agreement), 3)
        changed_quote = True
        with self.assertRaisesRegex(Refused, "plasma quote changed"):
            verify_inputs(docker, ("rpc", "observer"), pair, agreement)
        changed_quote = False
        docker.momentum_hash.return_value = "b" * 64
        with self.assertRaisesRegex(Refused, "acknowledgment changed"):
            verify_inputs(docker, ("rpc", "observer"), pair, agreement)

    def test_followup_requires_two_live_selected_account_heads(self):
        pair = create_pair()
        pair[0]["height"], pair[1]["height"] = 3, 4
        agreement = validate_pair(pair, ACTORS, followup=True)
        with self.assertRaisesRegex(Refused, "selected funded fixture profile"):
            validate_pair(pair, ACTORS)
        block = pair[1]
        docker = Mock()

        def request(target, method, params):
            if method == "ledger.getFrontierMomentum":
                return {"chainIdentifier": CHAIN_ID, "height": 3, "hash": ACK["hash"], "timestamp": 1000}
            if method == "ledger.getFrontierAccountBlock":
                selected = next(row for row in pair if row["address"] == params[0])
                return {"chainIdentifier": CHAIN_ID, "height": selected["height"] - 1,
                        "hash": selected["previousHash"], "address": selected["address"]}
            if method == "ledger.getUnconfirmedBlocksByAddress":
                return {"count": 0, "list": []}
            self.assertEqual(method, "embedded.plasma.getRequiredPoWForAccountBlock")
            return {"requiredDifficulty": 0, "requiredFusedPlasma": 100, "availablePlasma": 150}

        docker.request.side_effect = request
        docker.momentum_hash.return_value = ACK["hash"]
        self.assertEqual(verify_inputs(docker, ("rpc", "observer"), pair, agreement), 3)
        block["height"] = 2
        with self.assertRaisesRegex(Refused, "selected funded fixture profile"):
            validate_pair(pair, ACTORS, followup=True)


class CreateSubmissionJournalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.directory = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.directory)
        self.pair = create_pair()
        self.docker = Mock()

    def test_request_is_durable_before_each_call_and_replies_are_retained(self):
        def send(target, request):
            body = json.loads(request)
            leg = ("long", "short")[body["id"] - 1]
            self.assertEqual((self.path / f"{leg}-request.json").read_bytes(), request.encode())
            self.assertEqual(json.loads((self.path / "pair-intent.json").read_bytes())["outcome"], "UNKNOWN")
            if leg == "short":
                self.assertTrue((self.path / "long-reply.json").is_file())
            return encode({"jsonrpc": "2.0", "id": body["id"], "result": None})

        self.docker.rpc_bytes.side_effect = send
        result = submit_pair(self.docker, "rpc", self.pair, self.directory)
        self.assertEqual(result, [block["hash"] for block in self.pair])
        self.assertEqual(self.docker.rpc_bytes.call_count, 2)
        self.assertEqual(json.loads((self.path / "short-reply.json").read_bytes())["id"], 2)

    def test_unknown_first_reply_refuses_repeat_and_keeps_the_second_unsent(self):
        self.docker.rpc_bytes.side_effect = Refused("connection closed")
        with self.assertRaisesRegex(Refused, "connection closed"):
            submit_pair(self.docker, "rpc", self.pair, self.directory)
        self.assertTrue((self.path / "long-request.json").exists())
        self.assertFalse((self.path / "long-reply.json").exists())
        self.assertFalse((self.path / "short-request.json").exists())
        with self.assertRaises(FileExistsError):
            submit_pair(self.docker, "rpc", self.pair, self.directory)
        self.docker.rpc_bytes.assert_called_once()

    def test_rpc_refusal_is_retained_without_sending_the_second_leg(self):
        raw = encode({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000}})
        self.docker.rpc_bytes.return_value = raw
        with self.assertRaisesRegex(Refused, "reception is unresolved"):
            submit_pair(self.docker, "rpc", self.pair, self.directory)
        self.assertEqual((self.path / "long-reply.json").read_bytes(), raw)
        self.assertFalse((self.path / "short-request.json").exists())
        self.docker.rpc_bytes.assert_called_once()


if __name__ == "__main__":
    unittest.main()
