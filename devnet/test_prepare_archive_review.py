import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from prepare_archive_review import prepare
from runner import ROLES, Refused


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

    def candidate_capture_plans(self):
        peer_source = "7" * 64
        candidate = {"image_id": "sha256:" + "8" * 64, "compose_plan_sha256": "9" * 64}
        observation = self.retain("observation.json", {
            **candidate, "schema": "ptlc-rc3-candidate-observation-v1", "chain_id": CHAIN,
            "runtime": "READ_ONLY_OBSERVED", "genesis_momentum": ANCHOR["hash"], "action_permission": "none",
            "roles": dict.fromkeys(ROLES, "running"),
            "reported_ptlc_spork": {role: {"frontier": END, "status": "REPORTED_ACTIVE", "activated": True,
                                          "enforcement_height": 2} for role in ROLES},
        })
        observation.update(candidate)
        self.plan.update(required_corroborating_source=peer_source, candidate_observation=observation)
        primary_pages, peer_pages = [], []
        for page, request_id in ((self.first, 9), (self.second, 10)):
            anchor, end = page["history"]["anchor"], page["end"]
            peer = self.page(request_id, anchor, end)
            page["corroborating_exchange"] = {
                **{key: peer[key] for key in ("request_id", "request", "reply", "exchange_sha256")},
                "source_id": peer_source,
            }
            for planned, exchange in ((primary_pages, page), (peer_pages, peer)):
                planned.append({"anchor": anchor, "end": end, "request_id": exchange["request_id"],
                                "request": Path(exchange["request"]).read_text(encoding="ascii"),
                                "request_sha256": exchange["exchange_sha256"]["request"]})
        self.plan["pages"] = [self.retain("paired-first.json", self.first), self.retain("paired-second.json", self.second)]
        selection = {"schema": "ptlc-rc3-archive-capture-plan-v1", "scope": "local_candidate_boundary_samples",
                     "action_permission": "none", "chain_id": CHAIN, "genesis_momentum": ANCHOR["hash"],
                     "anchor": ANCHOR, "end": END, "observation_sha256": observation["sha256"],
                     "image_id": observation["image_id"], "compose_plan_sha256": observation["compose_plan_sha256"]}
        primary = {**selection, "role": "rpc", "source_id": SOURCE, "pages": primary_pages}
        peer = {**selection, "role": "observer", "source_id": peer_source, "pages": peer_pages}
        self.plan["candidate_capture_plans"] = {"primary": self.retain("primary-capture-plan.json", primary),
                                                "corroborating": self.retain("peer-capture-plan.json", peer)}
        return peer

    def test_binds_two_candidate_capture_roles_to_the_same_observation_and_every_exchange(self):
        self.candidate_capture_plans()
        prepared = json.loads(prepare(self.plan))
        self.assertEqual(prepared["candidate_observation"], self.plan["candidate_observation"])
        self.assertEqual(prepared["required_corroborating_source"], self.plan["required_corroborating_source"])
        self.assertEqual(prepared["corroborating_exchange"], self.first["corroborating_exchange"])
        self.assertEqual(prepared["continuation_pages"], self.plan["pages"][1:])
        self.assertNotIn("candidate_capture_plans", prepared)

    def test_refuses_substitution_of_observation_or_capture_role(self):
        peer = self.candidate_capture_plans()
        selected = self.plan["candidate_observation"]
        self.plan["candidate_observation"] = {
            **selected, **self.retain("other-observation.json", {"schema": "other"}),
        }
        with self.assertRaisesRegex(Refused, "selected candidate observation"):
            prepare(self.plan)
        self.plan["candidate_observation"] = selected
        peer["role"] = "rpc"
        self.plan["candidate_capture_plans"]["corroborating"] = self.retain("reused-role.json", peer)
        with self.assertRaisesRegex(Refused, "distinct roles"):
            prepare(self.plan)

    def test_refuses_incomplete_plan_or_unplanned_continuation_exchange(self):
        peer = self.candidate_capture_plans()
        peer_pages = peer["pages"]
        peer["pages"] = peer_pages[:1]
        self.plan["candidate_capture_plans"]["corroborating"] = self.retain("truncated.json", peer)
        with self.assertRaisesRegex(Refused, "cover every archive page"):
            prepare(self.plan)
        peer["pages"] = peer_pages
        peer_pages[1]["request"] += " "
        self.plan["candidate_capture_plans"]["corroborating"] = self.retain("replaced-request.json", peer)
        with self.assertRaisesRegex(Refused, "Retained exchange differs"):
            prepare(self.plan)
        peer_pages[1]["request_id"] = 7
        self.plan["candidate_capture_plans"]["corroborating"] = self.retain("reused-id.json", peer)
        with self.assertRaisesRegex(Refused, "request IDs must be distinct"):
            prepare(self.plan)

    def test_binds_first_and_continuation_candidate_keys_to_the_same_genesis_pin(self):
        digest = self.plan["genesis_producers"]["sha256"]
        self.first["producer_genesis_sha256"] = digest
        self.second["producer_genesis_sha256"] = digest
        self.plan["pages"] = [self.retain("bound-first.json", self.first), self.retain("bound-second.json", self.second)]
        prepared = json.loads(prepare(self.plan))
        self.assertEqual(prepared["producer_genesis_sha256"], digest)
        self.assertEqual(prepared["continuation_pages"], self.plan["pages"][1:])
        self.second["producer_genesis_sha256"] = "f" * 64
        self.plan["pages"][1] = self.retain("other-genesis.json", self.second)
        with self.assertRaisesRegex(Refused, "requires its original producer genesis"):
            prepare(self.plan)

    def account_exchange(self, label, block_hash, request_id, *, reply_id=None):
        request = self.retain(f"{label}-request.json", {
            "jsonrpc": "2.0", "id": request_id, "method": "ledger.getAccountBlockByHash", "params": [block_hash],
        })
        reply = self.retain(f"{label}-reply.json", {
            "jsonrpc": "2.0", "id": request_id if reply_id is None else reply_id, "result": {"hash": block_hash},
        })
        return {"block_hash": block_hash, "request": request, "reply": reply}

    def test_checks_originals_and_prepares_existing_native_send_and_receive_inputs(self):
        send = self.account_exchange("send", "8" * 64, 17)
        receive = self.account_exchange("receive", "9" * 64, 17)
        self.plan["account_exchanges"] = {"send": send, "contract_receive": receive}
        prepared = json.loads(prepare(self.plan))

        def native(rpc):
            return {"block_hash": rpc["block_hash"], "request": rpc["request"]["path"],
                    "reply": rpc["reply"]["path"], "reply_sha256": rpc["reply"]["sha256"]}

        self.assertEqual(prepared["signed_account_send"], {**native(send), "contract_receive": native(receive)})
        self.assertNotIn("account_exchanges", prepared)
        self.plan["account_exchanges"].pop("contract_receive")
        self.assertEqual(json.loads(prepare(self.plan))["signed_account_send"], native(send))

    def test_refuses_a_changed_original_or_an_exchange_for_a_different_block(self):
        exchange = self.account_exchange("send", "8" * 64, 17)
        self.plan["account_exchanges"] = {"send": {**exchange, "block_hash": "9" * 64}}
        with self.assertRaisesRegex(Refused, "Account request differs"):
            prepare(self.plan)
        self.plan["account_exchanges"]["send"] = self.account_exchange("mismatch", "8" * 64, 17, reply_id=18)
        with self.assertRaisesRegex(Refused, "reply does not match the request"):
            prepare(self.plan)
        self.plan["account_exchanges"]["send"] = exchange
        Path(exchange["request"]["path"]).write_bytes(b"{}")
        with self.assertRaisesRegex(Refused, "input digest differs"):
            prepare(self.plan)

    def test_refuses_duplicate_block_and_conflicting_native_account_input(self):
        send = self.account_exchange("send", "8" * 64, 17)
        self.plan["account_exchanges"] = {"send": send, "contract_receive": send}
        with self.assertRaisesRegex(Refused, "require distinct blocks"):
            prepare(self.plan)
        self.plan["signed_account_send"] = {}
        with self.assertRaisesRegex(Refused, "Select one input"):
            prepare(self.plan)


if __name__ == "__main__":
    unittest.main()
