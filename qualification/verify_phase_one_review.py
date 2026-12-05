#!/usr/bin/env python3
"""Check the current Phase 1 review pins and optionally their original results."""

import argparse
import json
import re
from pathlib import Path

from verify_cross_chain_review import HEX_SHA256, MAX_BYTES, read_blob, read_file, require, safe_relative, sha256
from verify_nom_early_handoff import GIT_ID, TEST_RESULT, check_ancestor, read_stream, text_git


SUBJECT = Path(__file__).with_name("phase-one-review-delta-v1.json")


def check_repository(repo, snapshot):
    revision = snapshot["revision"]
    require(GIT_ID.fullmatch(revision) and text_git(repo, "rev-parse", revision + "^{tree}") == snapshot["tree"],
            "Pinned review tree differs")
    for projection in snapshot["tested_projections"]:
        earlier = projection["revision"]
        check_ancestor(repo, earlier, revision)
        for name in projection["paths"]:
            path = safe_relative(name)
            require(text_git(repo, "rev-parse", f"{earlier}:{path}") == text_git(repo, "rev-parse", f"{revision}:{path}"),
                    "Current source differs from a tested projection")
    for name, digest in snapshot["files_sha256"].items():
        require(sha256(read_blob(repo, revision, name)) == digest, "Selected review file digest differs")
    return revision


def check_original_results(outputs, roots, expected):
    original = {name: read_stream(roots, pin) for name, pin in outputs.items()}
    devnet = original["devnet_tests"].decode("utf-8")
    tests = re.search(r"^Ran (\d+) tests in ", devnet, re.MULTILINE)
    require(tests and int(tests[1]) == expected["devnet_tests"] and devnet.rstrip().endswith("\nOK")
            and "test_binds_the_short_send_when_no_receive_was_selected" in devnet,
            "The original preparation result differs")
    native = original["native_tests"].decode("utf-8")
    counts = [int(match[1]) for line in native.splitlines() if (match := TEST_RESULT.fullmatch(line))]
    require(counts == expected["native_harness_counts"]
            and "momentum_archive_review_binds_exchange_and_exact_prefix_membership ... ok" in native,
            "The original native review result differs")
    require(original["c_abi_spec_cases"] == f"Passed {expected['c_abi_spec_cases']} C ABI cases\n".encode("ascii"),
            "The original C ABI result differs")
    for name, digest in expected["archive_receipt_digests"].items():
        result = json.loads(original[name])
        require(result == {"schema": "ptlc-nom-momentum-archive-receipt-check-v1", "receipt_digest": digest,
                           "verified": True, "action_permission": "none"}, "The original archive receipt check differs")
    expected_browser = expected["console_completions"]
    for name in ("console_webkit_wasm", "console_webkit_fallback"):
        result = json.loads(original[name])
        browser = result["browser"]
        require(browser["status"] == "PASS" and browser["engine"] == "WKWebView" and browser["persistent_data"] is False
                and {key: browser[key] for key in expected_browser} == expected_browser
                and result["refused_asset_requests"] == 0,
                "The original browser completion result differs")


def check(repos, subject, roots):
    require(subject["schema"] == "ptlc-phase-one-review-delta-v1"
            and subject["application_core"] == "NO_GO"
            and subject["runtime_ptlc"] == subject["independent_review"] == "NOT_ESTABLISHED",
            "Review subject boundary differs")
    require(repos.keys() == subject["repositories"].keys(), "Review repository selection differs")
    for pin in subject["original_results"].values():
        require(type(pin["bytes"]) is int and 0 <= pin["bytes"] <= MAX_BYTES and HEX_SHA256.fullmatch(pin["sha256"]),
                "Invalid original result pin")
    revisions = {name: check_repository(repo, subject["repositories"][name]) for name, repo in repos.items()}
    if roots:
        check_original_results(subject["original_results"], roots, subject["expected_results"])
    return {"schema": "ptlc-phase-one-review-delta-check-v1", "repositories": revisions,
            "source_pins": "MATCHED", "original_results": "MATCHED" if roots else "NOT_SUPPLIED",
            "application_core": subject["application_core"], "runtime_ptlc": subject["runtime_ptlc"],
            "independent_review": subject["independent_review"]}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--engine", type=Path, default=SUBJECT.parent.parent)
    cli.add_argument("--core", type=Path, required=True)
    cli.add_argument("--spec", type=Path, required=True)
    cli.add_argument("--object-root", type=Path, action="append", default=[])
    args = cli.parse_args()
    try:
        raw = read_file(SUBJECT, 32 * 1024)
        result = check({"engine": args.engine, "core": args.core, "spec": args.spec}, json.loads(raw), args.object_root)
    except (KeyError, OSError, TypeError, ValueError) as error:
        cli.exit(1, (str(error) if type(error) is ValueError else "Review inputs unavailable") + "\n")
    result["subject_sha256"] = sha256(raw)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
