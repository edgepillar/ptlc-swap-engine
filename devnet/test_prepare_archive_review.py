import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from prepare_archive_review import prepare
from runner import Refused


CHAIN = 69
SOURCE = "1" * 64
ANCHOR = {"height": 1, "hash": "2" * 64}
FIRST_END = {"height": 2, "hash": "3" * 64}
END = {"height": 3, "hash": "4" * 64}


class PrepareArchiveReviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.first = self.page(7, ANCHOR, FIRST_END)
        self.second = self.page(8, FIRST_END, END)
        self.plan = {
            "schema": "ptlc-nom-archive-review-plan-v1",
            "chain_id": CHAIN, "source_id": SOURCE, "anchor": ANCHOR, "earlier": ANCHOR,
            "end": END, "headers": [], "genesis_producers": self.retain("genesis.json", {}),
            "pages": [self.retain("page-1.json", self.first), self.retain("page-2.json", self.second)],
        }

    def retain(self, name, value):
        path = self.root / name
        raw = json.dumps(value, indent=2).encode("ascii") + b"\n"
        path.write_bytes(raw)
        return {"path": str(path), "sha256": hashlib.sha256(raw).hexdigest()}

    def page(self, request_id, anchor, end, response_id=None):
        start = anchor["height"] + 1
        request = self.retain(f"request-{request_id}.json", {
            "jsonrpc": "2.0", "id": request_id, "method": "ledger.getMomentumsByHeight", "params": [start, 1],
        })
        reply = self.retain(f"reply-{request_id}.json", {
            "jsonrpc": "2.0", "id": request_id if response_id is None else response_id,
            "result": {"count": end["height"] + 10, "list": [{**end, "previousHash": anchor["hash"]}]},
        })
        return {"schema": "ptlc-nom-momentum-page-v1", "chain_id": CHAIN, "end": end,
                "history": {"source_id": SOURCE, "anchor": anchor,
                            "producers": [{"momentum": end, "public_key": "7" * 64}]},
                "request_id": request_id, "request": request["path"], "reply": reply["path"],
                "exchange_sha256": {"request": request["sha256"], "reply": reply["sha256"]},
                "producer_selection": "5" * 64}

    def test_uses_exact_first_capture_and_original_continuation_manifest(self):
        prepared = json.loads(prepare(self.plan))
        self.assertEqual(prepared["schema"], "ptlc-nom-momentum-archive-v1")
        self.assertEqual(prepared["first_page_end"], FIRST_END)
        self.assertEqual(prepared["end"], END)
        self.assertEqual(prepared["exchange_sha256"], self.first["exchange_sha256"])
        self.assertEqual(prepared["continuation_pages"], self.plan["pages"][1:])

    def test_prepares_single_page_without_continuation_fields(self):
        self.plan["pages"].pop()
        self.plan["end"] = FIRST_END
        prepared = json.loads(prepare(self.plan))
        self.assertEqual(prepared["end"], FIRST_END)
        self.assertNotIn("first_page_end", prepared)
        self.assertNotIn("continuation_pages", prepared)

    def test_refuses_reordered_or_incomplete_pages(self):
        with self.assertRaisesRegex(Refused, "anchor differs"):
            prepare({**self.plan, "pages": list(reversed(self.plan["pages"]))})
        with self.assertRaisesRegex(Refused, "cover the selected end"):
            prepare({**self.plan, "pages": self.plan["pages"][:1]})

    def test_refuses_changed_manifest_and_mismatched_reply(self):
        bad = {**self.plan["pages"][1], "sha256": "6" * 64}
        with self.assertRaisesRegex(Refused, "digest differs"):
            prepare({**self.plan, "pages": [self.plan["pages"][0], bad]})
        wrong = self.page(9, FIRST_END, END, response_id=10)
        self.plan["pages"][1] = self.retain("wrong-page.json", wrong)
        with self.assertRaisesRegex(Refused, "reply does not match the request"):
            prepare(self.plan)

    def test_refuses_a_duplicate_corroborating_source(self):
        self.first["corroborating_exchange"] = {
            key: self.first[key] for key in ("request", "reply", "request_id", "exchange_sha256")
        }
        self.first["corroborating_exchange"]["source_id"] = SOURCE
        self.plan["pages"][0] = self.retain("duplicate-source-page.json", self.first)
        with self.assertRaisesRegex(Refused, "distinct source and request"):
            prepare(self.plan)

    def test_requires_the_same_selected_second_source_for_every_page(self):
        source = "7" * 64
        self.plan["required_corroborating_source"] = source
        with self.assertRaisesRegex(Refused, "lacks the required corroborating source"):
            prepare(self.plan)
        for primary, request_id, anchor, end in ((self.first, 9, ANCHOR, FIRST_END), (self.second, 10, FIRST_END, END)):
            peer = self.page(request_id, anchor, end)
            primary["corroborating_exchange"] = {
                **{key: peer[key] for key in ("request_id", "request", "reply", "exchange_sha256")},
                "source_id": source,
            }
        self.plan["pages"] = [self.retain("paired-first.json", self.first), self.retain("paired-second.json", self.second)]
        prepared = json.loads(prepare(self.plan))
        self.assertEqual(prepared["required_corroborating_source"], source)
        self.assertEqual(prepared["continuation_pages"], self.plan["pages"][1:])
        self.second["corroborating_exchange"]["source_id"] = "8" * 64
        self.plan["pages"][1] = self.retain("another-second.json", self.second)
        with self.assertRaisesRegex(Refused, "lacks the required corroborating source"):
            prepare(self.plan)


if __name__ == "__main__":
    unittest.main()
