#!/usr/bin/env python3
"""Verify the pinned sequence of NoM handoff receipts and optional original streams."""

import argparse
import json
import subprocess
from pathlib import Path

from verify_cross_chain_review import HEX_SHA256, git, read_blob, read_file, require, sha256
from verify_nom_early_handoff import GIT_ID, check_ancestor, check_projection, text_git
from verify_nom_follow_up_linux import ENGINE, MANIFESTS, RECEIPT_SCOPES, check_selected_handoff


BASELINE = "capture-short-send-depth"
SCHEMA = "ptlc-nom-handoff-receipt-chain-v1"
SUBJECT = Path(__file__).with_name("nom-handoff-receipt-chain-v1.json")


def pinned_receipt(engine, terminal, revision, scope, suffix, digest):
    require(GIT_ID.fullmatch(revision) and HEX_SHA256.fullmatch(digest), "Invalid receipt pin")
    path = f"evidence/nom-{scope}-native{suffix}.json"
    raw = read_blob(engine, revision, path)
    require(sha256(raw) == digest and read_blob(engine, terminal, path) == raw,
            "Historical receipt differs at the terminal revision")
    return json.loads(raw)


def check(raw, engine, core, object_roots):
    subject = json.loads(raw)
    require(subject["schema"] == SCHEMA, "Invalid receipt chain schema")
    rows = subject["receipts"]
    require(tuple(row["scope"] for row in rows) == RECEIPT_SCOPES, "Receipt selection or order differs")
    terminal = subject["engine_revision"]
    core_revision = subject["core_revision"]
    require(terminal == rows[-1]["evidence_revision"], "Terminal receipt revision differs")
    for checkout, revision, tree in ((engine, terminal, subject["engine_tree"]),
                                     (core, core_revision, subject["core_tree"])):
        require(GIT_ID.fullmatch(revision) and GIT_ID.fullmatch(tree)
                and text_git(checkout, "rev-parse", revision + "^{tree}") == tree, "Pinned source tree differs")

    baseline = subject["baseline"]
    prior_revision = baseline["evidence_revision"]
    prior_digest = baseline["linux_sha256"]
    baseline_report = pinned_receipt(engine, terminal, prior_revision, BASELINE, "-linux-arm64", prior_digest)
    require(baseline_report["schema"] == f"ptlc-nom-{BASELINE}-native-linux-arm64-v1"
            and baseline_report["subject_revisions"]["ptlc-crypto-core"] == core_revision,
            "Prior short-send depth receipt differs")

    results = []
    for row in rows:
        scope = row["scope"]
        revision = row["evidence_revision"]
        linux = pinned_receipt(engine, terminal, revision, scope, "-linux-arm64", row["linux_sha256"])
        pinned_receipt(engine, terminal, revision, scope, "", row["macos_sha256"])
        require(prior_revision != revision and linux["previous_linux_record_sha256"] == prior_digest,
                "Previous receipt link differs")
        check_ancestor(engine, prior_revision, revision)
        source = linux["subject_revisions"]["ptlc-swap-engine"]
        require(linux["subject_revisions"]["ptlc-crypto-core"] == core_revision, "Receipt core revision differs")
        check_ancestor(engine, source, revision)
        check_projection(engine, revision, source, {})
        manifests = (f"qualification/{leaf}" for leaf in MANIFESTS.values())
        require(not git(engine, "diff-tree", "-r", "--name-only", source, revision, "--", *manifests).strip(),
                "Receipt workspace manifests differ from the tested source")
        result = check_selected_handoff(object_roots, engine, core, scope=scope, evidence_revision=revision)
        results.append({"scope": scope, "evidence_revision": revision, "tested_engine_revision": source, **result})
        prior_revision, prior_digest = revision, row["linux_sha256"]

    return {"schema": SCHEMA, "subject_sha256": sha256(raw), "engine_revision": terminal,
            "core_revision": core_revision, "baseline": BASELINE, "receipts": results,
            "application_core": "NO_GO", "independent_review": "NOT_ESTABLISHED"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subject", type=Path, default=SUBJECT)
    parser.add_argument("--engine", type=Path, default=ENGINE)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--object-root", type=Path, action="append", default=[],
                        help="Search retained objects for original streams; repeat for additional roots")
    args = parser.parse_args()
    try:
        result = check(read_file(args.subject), args.engine, args.core, args.object_root)
    except (KeyError, TypeError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Receipt chain verification failed ({type(error).__name__})\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
