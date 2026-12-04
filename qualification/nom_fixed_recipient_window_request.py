"""Derive request heights from the pinned devnet account capture."""

import argparse
import hashlib
import json
from pathlib import Path


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/nom-fixed-recipient-modeled-window-native.json"
MAX_WINDOW = 64


def momentum(block, field):
    details = block[field]
    if field == "confirmationDetail":
        return details["momentumHeight"], details["momentumHash"]
    return details["height"], details["hash"]


def describe_case(parent_row, blocks, by_hash):
    parent = blocks[parent_row]
    child, = parent["descendantBlocks"]
    payout = by_hash[child["hash"]]
    unlock = parent["pairedAccountBlock"]
    receive = payout["pairedAccountBlock"]
    if (
        (unlock["blockType"], parent["blockType"], payout["blockType"], receive["blockType"]) != (2, 5, 4, 3)
        or parent["fromBlockHash"] != unlock["hash"]
        or parent["previousHash"] != payout["hash"]
        or receive["fromBlockHash"] != payout["hash"]
        or payout["toAddress"] != receive["address"]
    ):
        raise ValueError("recorded payout and receive links differ from the reviewed subject")

    anchor = momentum(unlock, "momentumAcknowledged")[0]
    unlock_at = momentum(unlock, "confirmationDetail")
    paid_at = momentum(payout, "confirmationDetail")
    receipt_ack = momentum(receive, "momentumAcknowledged")[0]
    receipt_at = momentum(receive, "confirmationDetail")[0]
    if (
        momentum(parent, "momentumAcknowledged") != unlock_at
        or momentum(parent, "confirmationDetail") != paid_at
        or not 0 < anchor < unlock_at[0] < paid_at[0] <= receipt_ack < receipt_at
        or receipt_at - anchor > MAX_WINDOW
    ):
        raise ValueError("reported heights do not fit a complete before and after window")

    return {
        "contract_receive_row": parent_row,
        "requested_anchor_height": anchor,
        "reported_unlock_height": unlock_at[0],
        "reported_payout_height": paid_at[0],
        "receipt_acknowledgment_height": receipt_ack,
        "before_tip_height": receipt_at - 1,
        "after_tip_height": receipt_at,
        "before_successors": receipt_at - 1 - anchor,
        "after_successors": receipt_at - anchor,
    }


def request_windows(raw):
    with RECEIPT.open("rb") as stream:
        fixture = json.load(stream)["fixture"]
    if len(raw) != fixture["bytes"] or hashlib.sha256(raw).hexdigest() != fixture["sha256"]:
        raise ValueError("fixture size or digest does not match the reviewed account capture")

    blocks = json.loads(raw)["result"]["list"]
    by_hash = {block["hash"]: block for block in blocks}
    if len(by_hash) != len(blocks) or {block["chainIdentifier"] for block in blocks} != {69}:
        raise ValueError("unexpected account capture or chain")
    cases = [describe_case(row, blocks, by_hash) for row in fixture["zero_based_contract_receive_rows"]]
    shortest = min(cases, key=lambda case: case["after_successors"])
    return {
        "fixture_sha256": fixture["sha256"],
        "height_scope": "REPORTED_BY_PINNED_DEVNET_ACCOUNT_CAPTURE",
        "source_momentum_windows": "ABSENT",
        "requires_independently_selected_anchor_and_producers": True,
        "shortest_contract_receive_row": shortest["contract_receive_row"],
        "cases": cases,
        "action_permission": "none",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    try:
        if not args.fixture.is_file():
            raise ValueError("fixture must be a regular file")
        with args.fixture.open("rb") as stream:
            report = request_windows(stream.read(1024 * 1024))
    except OSError:
        parser.exit(1, "Unable to read the fixture or review receipt.\n")
    except (ValueError, KeyError, TypeError, IndexError) as err:
        parser.exit(1, f"Cannot derive momentum windows ({err}).\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
