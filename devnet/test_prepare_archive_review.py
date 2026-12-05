import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from capture_candidate_page import account_capture_receipt
from capture_page import PTLC_CONTRACT
from prepare_archive_review import prepare
from prepare_ptlc_receive_request import prepare as prepare_receive_request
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

    def account_exchange(self, label, block_hash, request_id, *, reply_id=None, fields=None):
        request = self.retain(f"{label}-request.json", {
            "jsonrpc": "2.0", "id": request_id, "method": "ledger.getAccountBlockByHash", "params": [block_hash],
        })
        reply = self.retain(f"{label}-reply.json", {
            "jsonrpc": "2.0", "id": request_id if reply_id is None else reply_id,
            "result": {"hash": block_hash, **(fields or {})},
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

    def contract_page(self, first_send, second_send, *, first_type=4, second_type=5):
        predecessor, first, last = "a" * 64, "b" * 64, "c" * 64
        rows = [
            {"address": PTLC_CONTRACT, "height": 9, "previousHash": predecessor, "hash": first,
             "blockType": first_type, "fromBlockHash": first_send},
            {"address": PTLC_CONTRACT, "height": 10, "previousHash": first, "hash": last,
             "blockType": second_type, "fromBlockHash": second_send},
        ]
        return {"previous_hash": predecessor, "end_hash": last, "request": self.retain("ptlc-request.json", {
            "jsonrpc": "2.0", "id": 51, "method": "ledger.getAccountBlocksByHeight", "params": [PTLC_CONTRACT, 9, 2],
        }), "reply": self.retain("ptlc-reply.json", {
            "jsonrpc": "2.0", "id": 51, "result": {"count": 10, "list": rows},
        })}

    def test_prepares_an_exact_by_hash_request_for_the_selected_receive(self):
        send = "8" * 64
        page = self.contract_page(send, send)
        selection = {"schema": "ptlc-rc3-receive-request-input-v1", "page": page,
                     "send_hash": send, "request_id": 52}
        expected = {"id": 52, "jsonrpc": "2.0", "method": "ledger.getAccountBlockByHash", "params": [page["end_hash"]]}
        encoded = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        config = self.retain("receive-selection.json", selection)
        script = Path(__file__).with_name("prepare_ptlc_receive_request.py")
        output = subprocess.run([sys.executable, "-B", str(script), config["path"]], capture_output=True, timeout=5)
        self.assertEqual(output.returncode, 0, output.stderr)
        self.assertEqual(output.stdout, encoded)
        with self.assertRaisesRegex(Refused, "distinct request ID"):
            prepare_receive_request({**selection, "request_id": 51})

    def test_refuses_missing_ambiguous_and_unpinned_ptlc_receive_pages(self):
        send = "8" * 64
        selection = {"schema": "ptlc-rc3-receive-request-input-v1", "send_hash": send, "request_id": 52}
        for first_type, second_type in ((4, 4), (4, 5.0), (5, 5)):
            with self.subTest(first_type=first_type, second_type=second_type):
                page = self.contract_page(send, send, first_type=first_type, second_type=second_type)
                with self.assertRaisesRegex(Refused, "exactly one receive"):
                    prepare_receive_request({**selection, "page": page})
        page = self.contract_page("d" * 64, send)
        with self.assertRaisesRegex(Refused, "selected account end"):
            prepare_receive_request({**selection, "page": {**page, "end_hash": "d" * 64}})
        Path(page["reply"]["path"]).write_bytes(b"{}")
        with self.assertRaisesRegex(Refused, "input digest differs"):
            prepare_receive_request({**selection, "page": page})

    def test_archive_requires_the_by_hash_receive_to_match_its_discovery_page(self):
        send = self.account_exchange("send", "8" * 64, 50)
        page = self.contract_page("d" * 64, send["block_hash"])
        fields = {"address": PTLC_CONTRACT, "blockType": 5, "fromBlockHash": send["block_hash"]}
        receive = self.account_exchange("receive", page["end_hash"], 52, fields=fields)
        self.plan["account_exchanges"] = {"send": send, "contract_receive_page": page, "contract_receive": receive}
        prepared = json.loads(prepare(self.plan))
        self.assertEqual(prepared["signed_account_send"]["contract_receive"], {
            "block_hash": receive["block_hash"], "request": receive["request"]["path"],
            "reply": receive["reply"]["path"], "reply_sha256": receive["reply"]["sha256"],
        })
        self.assertNotIn("account_exchanges", prepared)
        self.plan["account_exchanges"]["contract_receive"] = self.account_exchange("other", "e" * 64, 53, fields=fields)
        with self.assertRaisesRegex(Refused, "differs from the selected PTLC page block"):
            prepare(self.plan)
        wrong = {**fields, "fromBlockHash": "e" * 64}
        self.plan["account_exchanges"]["contract_receive"] = self.account_exchange("wrong", receive["block_hash"], 54,
                                                                                  fields=wrong)
        with self.assertRaisesRegex(Refused, "does not link the selected PTLC receive and send"):
            prepare(self.plan)
        self.plan["account_exchanges"].pop("contract_receive")
        with self.assertRaisesRegex(Refused, "requires a by-hash receive exchange"):
            prepare(self.plan)

    def test_binds_the_verified_receive_and_send_to_the_short_handoff(self):
        send = self.account_exchange("send", "8" * 64, 50)
        page = self.contract_page("d" * 64, send["block_hash"])
        fields = {"address": PTLC_CONTRACT, "blockType": 5, "fromBlockHash": send["block_hash"]}
        receive = self.account_exchange("receive", page["end_hash"], 52, fields=fields)
        self.plan["account_exchanges"] = {"send": send, "contract_receive_page": page, "contract_receive": receive}
        handoff = {"journal": "synthetic-journal"}
        self.plan["short_handoff"] = handoff
        unbound = json.loads(prepare(self.plan))
        self.plan["account_exchanges"]["bind_short_handoff"] = True
        prepared = json.loads(prepare(self.plan))
        self.assertEqual(prepared["short_handoff"], {
            **handoff, "expected_short_block_hash": send["block_hash"], "unlock_receive": receive,
        })
        self.assertEqual(prepared["signed_account_send"], unbound["signed_account_send"])
        self.assertEqual(handoff, {"journal": "synthetic-journal"})

        for key, value in (("expected_short_block_hash", "e" * 64), ("unlock_receive", send)):
            with self.subTest(key=key):
                self.plan["short_handoff"] = {**handoff, key: value}
                with self.assertRaisesRegex(Refused, "differs from the selected PTLC receive or send"):
                    prepare(self.plan)
        self.plan.pop("short_handoff")
        with self.assertRaisesRegex(Refused, "requires a short handoff input"):
            prepare(self.plan)
        self.plan["short_handoff"] = handoff
        self.plan["account_exchanges"].pop("contract_receive_page")
        with self.assertRaisesRegex(Refused, "requires a PTLC receive page"):
            prepare(self.plan)
        self.plan["account_exchanges"]["bind_short_handoff"] = 1
        with self.assertRaisesRegex(Refused, "Invalid short handoff binding option"):
            prepare(self.plan)

    def test_binds_the_short_send_when_no_receive_was_selected(self):
        self.candidate_capture_plans()
        send = self.account_exchange("send", "8" * 64, 50)
        receipt = {"schema": "ptlc-rc3-account-capture-receipt-v1", "action_permission": "none",
                   "archive_plan_sha256": self.plan["candidate_capture_plans"]["primary"]["sha256"],
                   "source_id": SOURCE, "archive_end": END,
                   "exchange_sha256": {stream: send[stream]["sha256"] for stream in ("request", "reply")}}
        handoff = {"journal": "synthetic-journal"}
        self.plan["short_handoff"] = handoff
        self.plan["account_exchanges"] = {"send": send, "bind_short_handoff": True,
                                          "capture_receipts": {"send": self.retain("send-capture.json", receipt)}}
        prepared = json.loads(prepare(self.plan))
        self.assertEqual(prepared["short_handoff"], {**handoff, "expected_short_block_hash": send["block_hash"],
                                                    "unlock_receive": None})
        self.assertEqual(prepared["signed_account_send"]["block_hash"], send["block_hash"])
        self.assertNotIn("contract_receive", prepared["signed_account_send"])
        self.assertEqual(handoff, {"journal": "synthetic-journal"})

        self.plan["short_handoff"] = {**handoff, "unlock_receive": {"path": "selected-receive.json", "sha256": "9" * 64}}
        with self.assertRaisesRegex(Refused, "differs from the selected PTLC receive or send"):
            prepare(self.plan)

    def test_binds_each_retained_account_exchange_to_the_selected_primary_plan(self):
        self.candidate_capture_plans()
        send = self.account_exchange("send", "8" * 64, 50)
        page = self.contract_page("d" * 64, send["block_hash"])
        fields = {"address": PTLC_CONTRACT, "blockType": 5, "fromBlockHash": send["block_hash"]}
        receive = self.account_exchange("receive", page["end_hash"], 52, fields=fields)
        inputs = {"send": send, "contract_receive_page": page, "contract_receive": receive}
        expected = {"schema": "ptlc-rc3-account-capture-receipt-v1", "action_permission": "none",
                    "archive_plan_sha256": self.plan["candidate_capture_plans"]["primary"]["sha256"],
                    "source_id": SOURCE, "archive_end": END}
        receipts = {key: {**expected, "exchange_sha256": {s: value[s]["sha256"] for s in ("request", "reply")}}
                    for key, value in inputs.items()}
        verified = {key: self.retain(f"receipt-{key}.json", value) for key, value in receipts.items()}
        self.plan["short_handoff"] = {"journal": "synthetic-journal"}
        self.plan["account_exchanges"] = {**inputs, "bind_short_handoff": True, "capture_receipts": dict(verified)}
        prepared = json.loads(prepare(self.plan))
        self.assertEqual(prepared["short_handoff"]["unlock_receive"], receive)
        self.assertNotIn("capture_receipts", prepared)

        original = receipts["contract_receive"]
        for field, value in (("source_id", "7" * 64), ("archive_end", FIRST_END),
                             ("archive_plan_sha256", self.plan["candidate_capture_plans"]["corroborating"]["sha256"]),
                             ("exchange_sha256", receipts["contract_receive_page"]["exchange_sha256"])):
            with self.subTest(field=field):
                self.plan["account_exchanges"]["capture_receipts"]["contract_receive"] = self.retain(
                    "different-receipt.json", {**original, field: value})
                with self.assertRaisesRegex(Refused, "differs from the primary archive plan or original exchange"):
                    prepare(self.plan)
        self.plan["account_exchanges"]["capture_receipts"] = {"send": verified["send"]}
        with self.assertRaisesRegex(Refused, "Unexpected archive plan or manifest fields"):
            prepare(self.plan)
        self.plan["account_exchanges"]["capture_receipts"] = verified
        self.plan.pop("candidate_capture_plans")
        with self.assertRaisesRegex(Refused, "require the paired archive capture plans"):
            prepare(self.plan)

    def test_binds_original_short_funding_exchanges_to_the_handoff(self):
        self.candidate_capture_plans()
        send = self.account_exchange("unlock", "8" * 64, 50)
        create = self.account_exchange("create", "9" * 64, 52)
        page = self.contract_page("d" * 64, create["block_hash"])
        receive_fields = {"address": PTLC_CONTRACT, "blockType": 5, "fromBlockHash": create["block_hash"]}
        receive = self.account_exchange("create-receive", page["end_hash"], 53, fields=receive_fields)
        originals = {
            "send": send, "short_create": create, "short_create_receive": receive, "short_create_receive_page": page,
        }
        selection = {"source_id": SOURCE, "end": END}
        plan_digest = self.plan["candidate_capture_plans"]["primary"]["sha256"]

        def retain_receipt(name, exchange, *, context=selection):
            request, reply = (Path(exchange[stream]["path"]).read_bytes() for stream in ("request", "reply"))
            return self.retain(f"{name}-capture.json", account_capture_receipt(context, plan_digest, request, reply))

        receipts = {name: retain_receipt(name, exchange) for name, exchange in originals.items()}
        exchanges = {**originals, "bind_short_handoff": True, "capture_receipts": receipts}
        self.plan["account_exchanges"] = exchanges
        self.plan["short_handoff"] = {"journal": "synthetic-journal"}
        prepared = json.loads(prepare(self.plan))
        self.assertEqual(prepared["short_handoff"], {
            "journal": "synthetic-journal", "create": create, "create_receive": receive,
            "expected_short_block_hash": send["block_hash"], "unlock_receive": None,
        })
        self.assertEqual(prepared["signed_account_send"]["block_hash"], send["block_hash"])
        self.assertEqual(prepared["account_capture_binding"], {
            "plan": self.plan["candidate_capture_plans"]["primary"],
            "send": receipts["send"],
            "short_funding": {"create": receipts["short_create"], "receive": receipts["short_create_receive"]},
        })

        self.plan["account_exchanges"] = {key: value for key, value in exchanges.items() if key != "capture_receipts"}
        with self.assertRaisesRegex(Refused, "Short funding requires handoff binding and account capture receipts"):
            prepare(self.plan)
        self.plan["account_exchanges"] = {
            key: value for key, value in exchanges.items() if key != "short_create_receive_page"
        }
        with self.assertRaisesRegex(Refused, "Short funding requires the Create, receive and discovery page"):
            prepare(self.plan)
        self.plan["account_exchanges"] = {**exchanges, "capture_receipts": {
            **receipts, "short_create_receive": retain_receipt("other-tip", receive, context={**selection, "end": FIRST_END}),
        }}
        with self.assertRaisesRegex(Refused, "differs from the primary archive plan or original exchange"):
            prepare(self.plan)
        self.plan["account_exchanges"] = exchanges
        self.plan["short_handoff"]["create"] = send
        with self.assertRaisesRegex(Refused, "differs from the selected PTLC receive or send"):
            prepare(self.plan)
        del self.plan["short_handoff"]["create"]
        wrong = self.account_exchange("wrong-create-receive", page["end_hash"], 53,
                                      fields={**receive_fields, "fromBlockHash": send["block_hash"]})
        self.plan["account_exchanges"] = {
            **exchanges, "short_create_receive": wrong,
            "capture_receipts": {**receipts, "short_create_receive": retain_receipt("wrong-link", wrong)},
        }
        with self.assertRaisesRegex(Refused, "does not link the selected PTLC receive and send"):
            prepare(self.plan)


if __name__ == "__main__":
    unittest.main()
