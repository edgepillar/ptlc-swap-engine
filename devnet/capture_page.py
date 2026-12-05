#!/usr/bin/env python3
"""Capture one exact history reply from an isolated local RC3 role."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

from runner import Docker, NETWORK_PREFIX, PROJECT, ROLES, SHA256, Refused, require


MAX_REQUEST_BYTES = 4096
MAX_MOMENTUMS = 64
MAX_PTLC_ACCOUNT_BLOCKS = 16
MAX_PTLC_ACCOUNT_REPLY_BYTES = 256 * 1024
MAX_U64 = (1 << 64) - 1
PTLC_CONTRACT = "z1qxemdeddedxptlcxxxxxxxxxxxxxxxxx6lqady"


def unique_object(items):
    result = dict(items)
    require(len(result) == len(items), "Duplicate JSON object field")
    return result


def request_params(raw, method):
    require(0 < len(raw) <= MAX_REQUEST_BYTES, "Historical request exceeds the read bound")
    request = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object)
    require(isinstance(request, dict) and request.keys() == {"jsonrpc", "id", "method", "params"},
            "Unexpected historical request fields")
    require(request["jsonrpc"] == "2.0" and request["method"] == method,
            "Unexpected historical request method")
    request_id = request["id"]
    require(type(request_id) is int and 1 <= request_id <= MAX_U64 - 2, "Invalid historical request ID")
    return request_id, request["params"]


def checked_request(raw):
    request_id, params = request_params(raw, "ledger.getMomentumsByHeight")
    require(isinstance(params, list) and len(params) == 2, "Invalid historical request params")
    start, count = params
    require(type(start) is int and type(count) is int and 2 <= start <= MAX_U64
            and 1 <= count <= MAX_MOMENTUMS and start + count - 1 <= MAX_U64,
            "Historical request interval exceeds the read scope")
    return request_id, start, count


def checked_account_request(raw):
    request_id, params = request_params(raw, "ledger.getAccountBlockByHash")
    require(isinstance(params, list) and len(params) == 1 and isinstance(params[0], str)
            and SHA256.fullmatch(params[0]) and params[0] != "0" * 64, "Invalid account block selection")
    return request_id, params[0]


def checked_ptlc_account_page(raw, previous_hash, end_hash):
    request_id, params = request_params(raw, "ledger.getAccountBlocksByHeight")
    require(isinstance(params, list) and len(params) == 3 and params[0] == PTLC_CONTRACT,
            "Account page must select the RC3 PTLC contract")
    _, start, count = params
    require(type(start) is int and type(count) is int and 1 <= start <= MAX_U64
            and 1 <= count <= MAX_PTLC_ACCOUNT_BLOCKS and start + count - 1 <= MAX_U64,
            "PTLC account interval exceeds the read scope")
    require(SHA256.fullmatch(previous_hash) and (previous_hash == "0" * 64) == (start == 1)
            and end_hash is not None and SHA256.fullmatch(end_hash) and end_hash != "0" * 64,
            "Invalid PTLC account boundary hashes")
    return request_id, start, count


def checked_result(raw, request_id):
    reply = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(reply, dict) and reply.get("jsonrpc") == "2.0" and type(reply.get("id")) is int
            and reply["id"] == request_id and reply.get("error") is None and isinstance(reply.get("result"), dict),
            "Historical reply does not match the request")
    return reply["result"]


def checked_page_rows(raw, request_id, start, count, anchor_hash, *, address=None):
    result = checked_result(raw, request_id)
    rows = result["list"]
    require(type(result["count"]) is int and start + count - 1 <= result["count"] <= MAX_U64
            and isinstance(rows, list) and len(rows) == count, "Historical reply does not cover the selected interval")
    previous = anchor_hash
    for offset, row in enumerate(rows):
        require(isinstance(row, dict) and type(row.get("height")) is int and row["height"] == start + offset
                and row.get("previousHash") == previous, "Historical reply does not extend the selected anchor")
        if address is not None:
            require(row.get("address") == address, "Historical reply contains another account")
        previous = row["hash"]
        require(isinstance(previous, str) and SHA256.fullmatch(previous) and previous != "0" * 64,
                "Historical reply has an invalid block identifier")
    return rows


def check_page(raw, request_id, start, count, anchor_hash):
    rows = checked_page_rows(raw, request_id, start, count, anchor_hash)
    return rows[-1]["hash"] if rows else anchor_hash


def checked_ptlc_account_reply(raw, selection, previous_hash, end_hash):
    require(len(raw) <= MAX_PTLC_ACCOUNT_REPLY_BYTES, "PTLC account reply exceeds the read bound")
    request_id, start, count = selection
    rows = checked_page_rows(raw, request_id, start, count, previous_hash, address=PTLC_CONTRACT)
    require(rows[-1]["hash"] == end_hash, "Historical reply does not match the selected account end")
    return rows


def verify_source(docker, role, image_id, genesis):
    docker.inspect_model()
    docker.verify_image(image_id)
    docker.verify_internal_network()
    docker.verify_running_roles(image_id, (role,))
    require(docker.momentum_hash(role, 1) == genesis, "Local devnet genesis differs")


def capture(docker, role, image_id, genesis, anchor_hash, request, *, end_hash=None):
    selection = checked_request(request)
    verify_source(docker, role, image_id, genesis)
    return capture_momentum_reply(docker, role, anchor_hash, request, selection, end_hash)


def capture_momentum_reply(docker, target, anchor_hash, request, selection, end_hash):
    require(end_hash is None or (SHA256.fullmatch(end_hash) and end_hash != "0" * 64),
            "Invalid selected archive end hash")
    request_id, start, count = selection
    anchor_height = start - 1
    end_height = start + count - 1
    require(docker.momentum_hash(target, anchor_height) == anchor_hash, "Local historical anchor differs")
    selected_end = docker.momentum_hash(target, end_height)
    require(end_hash is None or selected_end == end_hash, "Local historical end differs")
    raw = docker.rpc_bytes(target, request.decode("ascii"))
    require(check_page(raw, request_id, start, count, anchor_hash) == selected_end,
            "Historical reply does not match the selected end")
    require(docker.momentum_hash(target, anchor_height) == anchor_hash, "Local historical anchor changed")
    require(docker.momentum_hash(target, end_height) == selected_end, "Local historical end changed")
    return raw


def capture_account(docker, role, image_id, genesis, anchor_height, anchor_hash, request):
    selection = checked_account_selection(anchor_height, request)
    verify_source(docker, role, image_id, genesis)
    return capture_account_reply(docker, role, anchor_height, anchor_hash, request, selection)


def checked_account_selection(anchor_height, request):
    check_account_anchor_height(anchor_height)
    return checked_account_request(request)


def check_account_anchor_height(anchor_height):
    require(type(anchor_height) is int and 1 <= anchor_height <= MAX_U64, "Invalid local archive anchor height")


def capture_account_reply(docker, target, anchor_height, anchor_hash, request, selection):
    request_id, block_hash = selection
    require(docker.momentum_hash(target, anchor_height) == anchor_hash, "Local historical anchor differs")
    raw = docker.rpc_bytes(target, request.decode("ascii"))
    require(checked_result(raw, request_id).get("hash") == block_hash, "Account reply does not match the selected hash")
    require(docker.momentum_hash(target, anchor_height) == anchor_hash, "Local historical anchor changed")
    return raw


def capture_ptlc_account_page(docker, target, anchor_height, anchor_hash, request, selection,
                              previous_hash, end_hash):
    require(docker.momentum_hash(target, anchor_height) == anchor_hash, "Local historical anchor differs")
    raw = docker.rpc_bytes(target, request.decode("ascii"))
    checked_ptlc_account_reply(raw, selection, previous_hash, end_hash)
    require(docker.momentum_hash(target, anchor_height) == anchor_hash, "Local historical anchor changed")
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--transport", choices=NETWORK_PREFIX, default="stock")
    parser.add_argument("--role", choices=ROLES, required=True)
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--genesis-momentum", required=True)
    parser.add_argument("--anchor-hash", required=True)
    parser.add_argument("--end-hash", help="Pin the last momentum of a page to a separately selected hash")
    parser.add_argument("--account-anchor-height", type=int,
                        help="Select account-by-hash capture and pin the archive anchor height")
    parser.add_argument("--request", type=Path, required=True)
    args = parser.parse_args()
    try:
        require(PROJECT.fullmatch(args.project), "Use the selected ptlc-rc3 project name")
        require(args.image_id.startswith("sha256:") and SHA256.fullmatch(args.image_id[7:]),
                "Pass the selected local image ID")
        require(all(SHA256.fullmatch(value) and value != "0" * 64
                    for value in (args.genesis_momentum, args.anchor_hash)),
                "Pass the selected genesis and archive anchor hashes")
        require(args.request.is_file(), "Historical request file unavailable")
        with args.request.open("rb") as stream:
            request = stream.read(MAX_REQUEST_BYTES + 1)
        docker = Docker(args.project, args.socket, transport=args.transport)
        if args.account_anchor_height is None:
            raw = capture(docker, args.role, args.image_id, args.genesis_momentum, args.anchor_hash, request,
                          end_hash=args.end_hash)
        else:
            require(args.end_hash is None, "An account-by-hash capture has no page end")
            raw = capture_account(docker, args.role, args.image_id, args.genesis_momentum,
                                  args.account_anchor_height, args.anchor_hash, request)
    except (Refused, OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Historical request or reply unavailable") + "\n")
    sys.stdout.buffer.write(raw)


if __name__ == "__main__":
    main()
