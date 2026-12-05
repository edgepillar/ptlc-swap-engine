#!/usr/bin/env python3
"""Prepare an exact account-by-hash read from a retained PTLC contract page."""

import argparse
import json
from pathlib import Path

from capture_page import checked_account_request, unique_object
from prepare_archive_review import MAX_CONFIG_BYTES, check_keys, read_file, select_ptlc_receive
from runner import Refused, require


def prepare(inputs):
    check_keys(inputs, {"schema", "send_hash", "request_id", "page"})
    require(inputs["schema"] == "ptlc-rc3-receive-request-input-v1", "Invalid receive request input schema")
    page_id, receive_hash = select_ptlc_receive(inputs["page"], inputs["send_hash"])
    request = {"jsonrpc": "2.0", "id": inputs["request_id"], "method": "ledger.getAccountBlockByHash",
               "params": [receive_hash]}
    encoded = json.dumps(request, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
    request_id, _ = checked_account_request(encoded)
    require(request_id != page_id, "The receive read requires a distinct request ID")
    return encoded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("selection", type=Path)
    args = parser.parse_args()
    try:
        inputs = json.loads(read_file(args.selection, MAX_CONFIG_BYTES).decode("utf-8"), object_pairs_hook=unique_object)
        result = prepare(inputs)
    except (Refused, TypeError, KeyError, ValueError, OSError) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Receive request input unavailable") + "\n")
    print(result.decode("ascii"), end="")


if __name__ == "__main__":
    main()
