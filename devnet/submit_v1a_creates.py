#!/usr/bin/env python3
"""Submit one selected Create pair on the funded RC3 fixture."""

import argparse
import base64
import json
import os
import subprocess
from pathlib import Path

from capture_page import PTLC_CONTRACT, unique_object
from observe_candidate import verified_staged_roles, verify_role_config
from prepare_archive_review import read_pinned
from runner import Docker, Refused, SHA256, require


CHAIN_ID = 69138002
GENESIS_MOMENTUM = "2cf76f45fc51ca7cbdfaf3841d4b426928da43e9e2fc5f5fa58435455b8a6d3b"
GENESIS_SHA256 = "8dea336234e306f27d956a3e44ef25d0737d725f8b346a37d77c8b8844b453e0"
PROJECT = "ptlc-rc3-funded-v1a"
ROLES = ("rpc", "observer")
TOKENS = ("zts1znnxxxxxxxxxxxxx9z4ulx", "zts1qsrxxxxxxxxxxxxxmrhjll")
LEGS = ("long", "short")
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
MAX_JSON = 64 * 1024


def decode(raw):
    require(0 < len(raw) <= MAX_JSON, "JSON exceeds the local RPC bound")
    return json.loads(raw, object_pairs_hook=unique_object)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def address_bytes(address):
    require(isinstance(address, str) and len(address) == 40 and address.startswith("z1")
            and all(char in BECH32 for char in address[2:]), "Invalid fixture address")
    value = 0
    for char in address[2:-6]:
        value = (value << 5) | BECH32.index(char)
    result = value.to_bytes(20, "big")
    require(result[0] == 0, "Fixture address is outside the user class")
    return result


def validate_pair(pair, actors, followup=False):
    require(isinstance(pair, list) and len(pair) == len(actors) == 2 and actors[0] != actors[1],
            "Expected two distinct fixture accounts and their Creates")
    expiries, points = [], []
    for i, block in enumerate(pair):
        height = block["height"]
        require(type(height) is int and (3 <= height < 2**64 if followup else height == 2)
                and block["chainIdentifier"] == CHAIN_ID and block["version"] == 1 and block["blockType"] == 2
                and block["address"] == actors[i] and block["toAddress"] == PTLC_CONTRACT
                and block["amount"] == "100000000" and block["tokenStandard"] == TOKENS[i]
                and block["difficulty"] == 0 and type(block["fusedPlasma"]) is int
                and block["fusedPlasma"] > 0 and not block["descendantBlocks"]
                and block["nonce"] == "0000000000000000" and block["fromBlockHash"] == "0" * 64
                and all(SHA256.fullmatch(block[key]) and block[key] != "0" * 64
                        for key in ("hash", "previousHash")),
                "Create is outside the selected funded fixture profile")
        data = base64.b64decode(block["data"], validate=True)
        require(len(data) == 196 and data[:4] == bytes.fromhex("22cec8ee")
                and int.from_bytes(data[36:68], "big") == 1
                and int.from_bytes(data[68:100], "big") == 128
                and data[100:132] == bytes(12) + address_bytes(actors[1 - i])
                and int.from_bytes(data[132:164], "big") == 32,
                "Create calldata differs from the fixed-recipient v1a profile")
        require(len(base64.b64decode(block["publicKey"], validate=True)) == 32
                and len(base64.b64decode(block["signature"], validate=True)) == 64,
                "Create authorization lengths differ")
        expiries.append(int.from_bytes(data[4:36], "big", signed=True))
        points.append(data[164:])
    ack = pair[0]["momentumAcknowledged"]
    require(ack == pair[1]["momentumAcknowledged"] and type(ack["height"]) is int and ack["height"] > 2
            and SHA256.fullmatch(ack["hash"]) and ack["hash"] not in ("0" * 64, GENESIS_MOMENTUM)
            and expiries[0] > expiries[1] > 0 and points[0] != points[1]
            and pair[0]["hash"] != pair[1]["hash"],
            "Pair requires distinct locks and a shared post-bootstrap acknowledgment")
    return ack, expiries


def frontier(row):
    require(row["chainIdentifier"] == CHAIN_ID and type(row["height"]) is int
            and row["height"] >= 2 and SHA256.fullmatch(row["hash"])
            and type(row["timestamp"]) is int and row["timestamp"] > 0,
            "Unexpected funded chain frontier")
    return row["height"], row["hash"], row["timestamp"]


def verify_inputs(docker, targets, pair, agreement):
    ack, expiries = agreement
    samples = [frontier(docker.request(target, "ledger.getFrontierMomentum", []))
               for target in targets]
    require(samples[0] == samples[1] and samples[0][0] >= ack["height"]
            and min(expiries) > samples[0][2],
            "Funded roles disagree, lag the acknowledgment or have reached expiry")
    for target in targets:
        require(docker.momentum_hash(target, ack["height"]) == ack["hash"],
                "Selected acknowledgment changed")
        for block in pair:
            head = docker.request(target, "ledger.getFrontierAccountBlock", [block["address"]])
            require(head is not None and head["chainIdentifier"] == CHAIN_ID
                    and head["hash"] == block["previousHash"] and head["height"] == block["height"] - 1
                    and head["address"] == block["address"],
                    "Fixture account head changed")
            pending = docker.request(target, "ledger.getUnconfirmedBlocksByAddress", [block["address"], 0, 1])
            require(pending["count"] == 0 and pending["list"] == [],
                    "Fixture account already has an unconfirmed send")
            quote = docker.request(target, "embedded.plasma.getRequiredPoWForAccountBlock", [{
                "address": block["address"], "blockType": 2, "toAddress": PTLC_CONTRACT, "data": block["data"],
            }])
            require(quote["requiredDifficulty"] == 0
                    and quote["requiredFusedPlasma"] == block["fusedPlasma"]
                    and quote["availablePlasma"] >= block["fusedPlasma"],
                    "Fused-only plasma quote changed")
    for target in targets:
        current = frontier(docker.request(target, "ledger.getFrontierMomentum", []))
        require(current[0] >= samples[0][0] and min(expiries) > current[2]
                and docker.momentum_hash(target, samples[0][0]) == samples[0][1],
                "Funded observation changed during preflight")
    return samples[0][0]


def retain(directory, name, raw):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(directory)


def submit_pair(docker, target, pair, directory):
    # Use one fixed journal per selected pair. Keep it on every failure
    # path, including a disconnect after the node took the first request.
    retain(directory, "pair-intent.json", encode({
        "chain_id": CHAIN_ID, "genesis": GENESIS_MOMENTUM,
        "create_hashes": [block["hash"] for block in pair], "outcome": "UNKNOWN",
    }))
    accepted = []
    for i, (leg, block) in enumerate(zip(LEGS, pair), 1):
        request = encode({"jsonrpc": "2.0", "id": i, "method": "ledger.publishRawTransaction",
                          "params": [block]})
        retain(directory, leg + "-request.json", request)
        raw = docker.rpc_bytes(target, request.decode("ascii"))
        require(0 < len(raw) <= MAX_JSON, "Create reply exceeds the bound")
        retain(directory, leg + "-reply.json", raw)
        reply = decode(raw)
        require(reply.get("jsonrpc") == "2.0" and type(reply.get("id")) is int and reply["id"] == i
                and reply.get("error") is None and "result" in reply and reply["result"] is None,
                "Create reception is unresolved in the journal")
        accepted.append(block["hash"])
    return accepted


def run(args):
    inputs = decode(read_pinned({"path": args.selection, "sha256": args.selection_sha256}, MAX_JSON))
    schema = inputs["schema"]
    followup = schema == "ptlc-rc3-v1a-followup-create-submission-selection-v1"
    require(followup or schema == "ptlc-rc3-v1a-create-submission-selection-v1", "Unexpected selection schema")
    staging = decode(read_pinned(inputs["staging"], MAX_JSON))
    runtime = decode(read_pinned(inputs["runtime_pins"], MAX_JSON))
    pair = decode(read_pinned(inputs["signed_pair"], MAX_JSON))
    genesis = decode(read_pinned(inputs["funded_genesis"], MAX_JSON))
    plan, image, genesis_ctx, staged = (staging[key] for key in ("plan", "image", "genesis", "staging"))
    require(plan["project"] == PROJECT and plan["candidate_chain_id"] == CHAIN_ID
            and plan["genesis_momentum"] == GENESIS_MOMENTUM and plan["image_id"] == runtime["image_id"]
            and image["genesis_sha256"] == runtime["native_genesis"]["sha256"] == GENESIS_SHA256
            and inputs["funded_genesis"]["sha256"] == GENESIS_SHA256 and genesis["ChainIdentifier"] == CHAIN_ID,
            "Selection does not match the funded RC3 runtime")
    actors = [block["Address"] for block in genesis["GenesisBlocks"]["Blocks"][-2:]]
    agreement = validate_pair(pair, actors, followup=followup)
    docker = Docker(PROJECT, args.socket, transport="libp2p", plan=plan["compose_model"])
    known = verified_staged_roles(docker, plan, image, genesis_ctx, staged)
    targets = []
    for role in ROLES:
        container = known[role]
        require(container["State"]["Running"] is True, "Selected fixture role is stopped")
        verify_role_config(docker, container["Id"], runtime["expected_config_sha256"][role])
        require(docker.momentum_hash(container["Id"], 1) == GENESIS_MOMENTUM,
                "Running fixture genesis differs")
        targets.append(container["Id"])
    observed_height = verify_inputs(docker, targets, pair, agreement)
    if args.mode == "check":
        return {"status": "PREFLIGHT_PASSED", "observed_height": observed_height}
    require(args.journal is not None, "Submission requires the owned fixture journal")
    fd = os.open(args.journal, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        accepted = submit_pair(docker, targets[0], pair, fd)
    finally:
        os.close(fd)
    return {"status": "RPC_ACCEPTED", "observed_height": observed_height, "create_hashes": accepted}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "submit"))
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--selection", required=True, type=Path)
    parser.add_argument("--selection-sha256", required=True)
    parser.add_argument("--journal", type=Path)
    args = parser.parse_args()
    try:
        report = run(args)
    except (Refused, OSError, KeyError, TypeError, ValueError, subprocess.TimeoutExpired) as exc:
        message = str(exc) if isinstance(exc, Refused) else "Fixture submission or journal unavailable"
        parser.exit(1, message + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
