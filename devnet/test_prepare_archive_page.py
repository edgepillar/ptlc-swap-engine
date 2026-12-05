import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from plan_archive_capture import plan_pages
from prepare_archive_page import prepare
from runner import Refused


SOURCE = "a" * 64
CHAIN = 619


def point(height):
    return {"height": height, "hash": f"{height:064x}"}


class PrepareArchivePageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        anchor, end = point(1), point(3)
        pages = plan_pages(lambda height: point(height)["hash"], anchor, end, 18)
        self.plan = {"schema": "ptlc-rc3-archive-capture-plan-v1", "action_permission": "none",
                     "source_id": SOURCE, "chain_id": CHAIN, "pages": pages}
        self.request = pages[0]["request"].encode("ascii")
        self.producers = {"schema": "ptlc-nom-archive-producer-pins-v1", "source_id": SOURCE, "chain_id": CHAIN,
                          "anchor": anchor, "end": end, "producers": [
                              {"momentum": point(height), "public_key": f"{height:02x}" * 32}
                              for height in (3, 2)
                          ]}
        self.rows = [
            {**point(height), "previousHash": point(height - 1)["hash"], "chainIdentifier": CHAIN,
             "publicKey": base64.b64encode(bytes([height]) * 32).decode("ascii")} for height in (2, 3)
        ]
        self.inputs = {"schema": "ptlc-nom-archive-page-input-v1", "page": 1,
                       "capture_plan": self.retain("plan.json", self.plan),
                       "request": self.retain("request.json", self.request),
                       "reply": self.retain("reply.json", self.reply()),
                       "producers": self.retain("producers.json", self.producers)}

    def retain(self, name, value):
        path = self.root / name
        payload = value if isinstance(value, bytes) else json.dumps(value, sort_keys=True).encode("ascii")
        path.write_bytes(payload)
        return {"path": str(path), "sha256": hashlib.sha256(payload).hexdigest()}

    def reply(self):
        return {"jsonrpc": "2.0", "id": 18, "result": {"count": 9, "list": self.rows}}

    def corroborating(self, source="e" * 64, request_id=19, end_height=3, rows=None):
        pages = plan_pages(lambda height: point(height)["hash"], point(1), point(end_height), request_id)
        plan = {**self.plan, "source_id": source, "pages": pages}
        body = {"jsonrpc": "2.0", "id": request_id,
                "result": {"count": 11, "list": self.rows[:end_height-1] if rows is None else rows}}
        return {"page": 1, "capture_plan": self.retain("peer-plan.json", plan),
                "request": self.retain("peer-request.json", pages[0]["request"].encode("ascii")),
                "reply": self.retain("peer-reply.json", body)}

    def test_emits_the_exact_rpc_digests_and_orders_selected_producers(self):
        result = json.loads(prepare(self.inputs))
        self.assertEqual(result["schema"], "ptlc-nom-momentum-page-v1")
        self.assertEqual(result["request_id"], 18)
        self.assertEqual(result["history"]["producers"], list(reversed(self.producers["producers"])))
        self.assertEqual(result["exchange_sha256"], {key: self.inputs[key]["sha256"] for key in ("request", "reply")})
        self.assertEqual(result["end"], point(3))
        self.producers["producers"].reverse()
        self.inputs["producers"] = self.retain("ordered-producers.json", self.producers)
        self.assertEqual(json.loads(prepare(self.inputs)), result)

    def test_refuses_equivalent_request_bytes_outside_the_plan(self):
        self.inputs["request"] = self.retain("another-request.json", self.request + b"\n")
        with self.assertRaisesRegex(Refused, "request differs from the capture plan"):
            prepare(self.inputs)

    def test_refuses_reply_digest_or_endpoint_changes(self):
        old = self.inputs["reply"]
        self.inputs["reply"] = {**old, "sha256": "b" * 64}
        with self.assertRaisesRegex(Refused, "input digest differs"):
            prepare(self.inputs)
        self.rows[1]["hash"] = "c" * 64
        self.inputs["reply"] = self.retain("different-end.json", self.reply())
        with self.assertRaisesRegex(Refused, "reply end differs"):
            prepare(self.inputs)

    def test_refuses_rpc_key_disagreement_and_wrong_selection_source(self):
        self.rows[1]["publicKey"] = base64.b64encode(b"b" * 32).decode("ascii")
        self.inputs["reply"] = self.retain("other-producer.json", self.reply())
        with self.assertRaisesRegex(Refused, "record differs from the selected producer"):
            prepare(self.inputs)
        self.producers["source_id"] = "d" * 64
        self.inputs["producers"] = self.retain("other-producer-scope.json", self.producers)
        with self.assertRaisesRegex(Refused, "selection differs from the planned page"):
            prepare(self.inputs)

    def test_emits_second_planned_exchange_with_separate_original_digests(self):
        peer = self.corroborating()
        self.inputs["corroborating_capture"] = peer
        result = json.loads(prepare(self.inputs))
        self.assertEqual(result["corroborating_exchange"], {
            "source_id": "e" * 64, "request_id": 19,
            "request": peer["request"]["path"], "reply": peer["reply"]["path"],
            "exchange_sha256": {name: peer[name]["sha256"] for name in ("request", "reply")},
        })

    def test_refuses_reused_source_or_request_and_a_different_peer_interval(self):
        for options, diagnostic in (({"source": SOURCE}, "distinct source"),
                                    ({"request_id": 18}, "distinct source"),
                                    ({"end_height": 2}, "different page")):
            with self.subTest(options=options):
                self.inputs["corroborating_capture"] = self.corroborating(**options)
                with self.assertRaisesRegex(Refused, diagnostic):
                    prepare(self.inputs)

    def test_refuses_second_source_producer_key_disagreement(self):
        rows = [{**self.rows[0], "publicKey": base64.b64encode(b"z" * 32).decode("ascii")}, self.rows[1]]
        self.inputs["corroborating_capture"] = self.corroborating(rows=rows)
        with self.assertRaisesRegex(Refused, "record differs from the selected producer"):
            prepare(self.inputs)

    def test_derives_provisional_pins_from_the_capture_and_records_the_original_genesis(self):
        self.inputs["corroborating_capture"] = self.corroborating()
        expected = json.loads(prepare(self.inputs))
        self.inputs.pop("producers")
        genesis = self.retain("genesis.json", {"ChainIdentifier": CHAIN})
        self.inputs["genesis_producers"] = genesis
        self.assertEqual(json.loads(prepare(self.inputs)), {**expected, "producer_genesis_sha256": genesis["sha256"]})

    def test_refuses_mixed_or_wrong_chain_genesis_and_malformed_candidate_keys(self):
        self.inputs["genesis_producers"] = self.retain("genesis.json", {"ChainIdentifier": CHAIN + 1})
        with self.assertRaisesRegex(Refused, "either producer pins or a pinned producer genesis"):
            prepare(self.inputs)
        self.inputs.pop("producers")
        with self.assertRaisesRegex(Refused, "Producer genesis differs"):
            prepare(self.inputs)
        self.inputs["genesis_producers"] = self.retain("genesis.json", {"ChainIdentifier": CHAIN})
        self.rows[1]["publicKey"] = "AQ=="
        self.inputs["reply"] = self.retain("invalid-key.json", self.reply())
        with self.assertRaisesRegex(Refused, "Invalid archive identity or digest"):
            prepare(self.inputs)


if __name__ == "__main__":
    unittest.main()
