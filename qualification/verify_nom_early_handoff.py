#!/usr/bin/env python3
"""Check the pinned NoM early-handoff source and retained offline test receipts."""

import argparse
import json
import re
import subprocess
from pathlib import Path

from cargo_graph import fingerprint, normalized_graph
from verify_cross_chain_review import (
    BEGIN, HEX_SHA256, MAX_BYTES, PASS, git, read_blob, read_file, require, sha256,
    test_membership, verify_dependency_inputs,
)


SUBJECT = Path(__file__).with_name("nom-early-handoff-review-v1.json")
GIT_ID = re.compile(r"[0-9a-f]{40}")
TEST_RESULT = re.compile(
    r"test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out; finished in [\d.]+s",
)
ENGINE_INPUTS = ("Cargo.toml", "src", "tests", "fixtures")


def text_git(repo, *args):
    return git(repo, *args).decode("ascii").strip()


def check_ancestor(repo, earlier, later):
    require(GIT_ID.fullmatch(earlier) and GIT_ID.fullmatch(later), "Invalid source revision")
    require(text_git(repo, "merge-base", earlier, later) == earlier, "Source ancestry differs")


def check_commands(commands):
    for command in commands.values():
        require(command["actual_exit"] == 0 and command["output_complete"] is True,
                "Native command did not finish successfully")
        for stream in ("stdout", "stderr"):
            pin = command[stream]
            require(type(pin["bytes"]) is int and 0 <= pin["bytes"] <= MAX_BYTES
                    and HEX_SHA256.fullmatch(pin["sha256"]), "Invalid native stream pin")


def read_stream(roots, pin):
    for root in roots:
        path = root / pin["sha256"]
        try:
            raw = read_file(path, pin["bytes"])
        except FileNotFoundError:
            continue
        require(len(raw) == pin["bytes"] and sha256(raw) == pin["sha256"],
                "Original native stream digest differs")
        return raw
    raise ValueError("Original native stream is missing")


def check_selected_harness(raw, expected):
    content = raw.decode("ascii").strip().splitlines()
    require(len(content) >= 3, "Selected native harness is incomplete")
    declared = BEGIN.fullmatch(content[0])
    summary = TEST_RESULT.fullmatch(content[-1])
    require(declared and summary and int(declared[1]) == len(expected) == int(summary[1]),
            "Selected native harness count differs")
    names = []
    for line in content[1:-1]:
        if line:
            matched = PASS.fullmatch(line)
            require(matched, "Unexpected selected native test result")
            names.append(matched[1])
    require(sorted(names) == sorted(expected), "Selected native test identity differs")


def check_projection(engine, revision, base, changed):
    changed_paths = git(engine, "diff-tree", "-r", "--no-renames", "--name-only", "-z",
                        base, revision, "--", *ENGINE_INPUTS).decode("ascii").split("\0")
    require(set(filter(None, changed_paths)) == changed.keys(), "Engine source projection differs")
    for path, digest in changed.items():
        require(HEX_SHA256.fullmatch(digest) and sha256(read_blob(engine, revision, path)) == digest,
                "Executed engine file differs")


def check_report(engine, core, subject, row, roots, graph):
    revision = row["revision"]
    raw = read_blob(engine, revision, row["path"])
    require(sha256(raw) == row["sha256"] and raw == read_blob(engine, subject["engine_revision"], row["path"]),
            "Native receipt differs at the selected source")
    report = json.loads(raw)
    require(report["schema"] == row["schema"], "Native receipt schema differs")
    require(report["lock_sha256"] == subject["workspace_files_sha256"]["qualification/Cargo.workspace.lock"],
            "Native workspace lock differs")
    parent = text_git(engine, "rev-parse", revision + "^")
    if row["profile"] == "workspace":
        require(report["engine_base"] == parent and report["qualification"] == "PASSED_OFFLINE",
                "Workspace receipt source or result differs")
        require(report["platform"] == "darwin-arm64", "Workspace receipt platform differs")
        projection = report["source_projections"]
        require(projection["ptlc-crypto-core"] == report["core_source"], "Workspace core projection differs")
        check_ancestor(engine, projection["ptlc-swap-engine"], parent)
        check_projection(engine, revision, projection["ptlc-swap-engine"], report["source_changes"])
        commands = {"metadata": report["dependency_metadata"], "native": report["native_test"]}
        cases = report["test_cases"]
    else:
        require(row["profile"] == "selected", "Unknown native receipt profile")
        projection = report["base_revisions"]
        require(projection["ptlc-swap-engine"] == parent and report["platform"] == subject["target"],
                "Selected receipt source or platform differs")
        require(report["candidate_files"] == report["candidate_files_sha256"], "Conflicting candidate file pins")
        check_projection(engine, revision, parent, report["candidate_files"])
        commands = report["commands"]
        require(commands.keys() == {"metadata", "build", *report["tests"]}, "Selected command membership differs")
        cases = sum(len(names) for names in report["tests"].values())
    check_ancestor(core, projection["ptlc-crypto-core"], subject["core_revision"])
    check_commands(commands)
    membership = None
    if roots:
        for command in commands.values():
            read_stream(roots, command["stderr"])
        meta = read_stream(roots, commands["metadata"]["stdout"])
        require(fingerprint(normalized_graph(json.loads(meta))) == graph, "Original native dependency graph differs")
        if row["profile"] == "workspace":
            membership, tests = test_membership(read_stream(roots, commands["native"]["stdout"]).decode("ascii"))
            require(membership["case_count"] == cases and membership["harness_count"] == report["harnesses"],
                    "Original workspace test count differs")
            required = [report["added_test"]] if "added_test" in report else report["updated_cases"]
            require(set(required) <= tests, "Required early handoff case is missing")
        else:
            read_stream(roots, commands["build"]["stdout"])
            for harness, expected in report["tests"].items():
                check_selected_harness(read_stream(roots, commands[harness]["stdout"]), expected)
    result = {"revision": revision, "profile": row["profile"], "reported_cases": cases}
    if membership is not None:
        result["workspace_test_membership"] = membership
    return result


def check(engine, core, subject, roots, dependency_inputs=None):
    require(subject["schema"] == "ptlc-nom-early-handoff-review-subject-v1", "Review subject schema differs")
    require(subject["application_core"] == "NO_GO" and subject["independent_review"] == "NOT_ESTABLISHED",
            "Review boundary differs")
    for repo, label in ((engine, "engine"), (core, "core")):
        revision = subject[label + "_revision"]
        require(GIT_ID.fullmatch(revision), "Invalid selected revision")
        require(text_git(repo, "rev-parse", revision + "^{tree}") == subject[label + "_tree"], "Selected source tree differs")
    revision = subject["engine_revision"]
    for path, digest in subject["workspace_files_sha256"].items():
        require(sha256(read_blob(engine, revision, path)) == digest, "Portable workspace pin differs")
    require(sha256(read_file(SUBJECT.with_name("cargo_graph.py")))
            == subject["workspace_files_sha256"]["qualification/cargo_graph.py"],
            "Local dependency graph checker differs")
    inventory = subject["dependency_inventory"]
    raw = read_blob(engine, revision, inventory["path"])
    require(sha256(raw) == inventory["sha256"], "Dependency inventory digest differs")
    dependency = json.loads(raw)
    require(dependency["target"] == subject["target"]
            and dependency["workspace_files_sha256"] == subject["workspace_files_sha256"],
            "Dependency inventory target or workspace differs")
    if dependency_inputs is not None:
        verify_dependency_inputs(
            dependency,
            lambda name: read_file(dependency_inputs / "registry" / name, 16 * 1024 * 1024),
            lambda name: read_file(dependency_inputs / "vendor" / name, 16 * 1024 * 1024),
        )
    rows = subject["reports"]
    require(len(rows) == 4 and rows[-1]["revision"] == revision, "Review receipt selection differs")
    require(len({row["revision"] for row in rows}) == len(rows), "Duplicate review receipt revision")
    previous = rows[0]["revision"]
    results = []
    for row in rows:
        check_ancestor(engine, previous, row["revision"])
        check_ancestor(engine, row["revision"], revision)
        results.append(check_report(engine, core, subject, row, roots, dependency["dependency_graph"]))
        previous = row["revision"]
    return {
        "schema": "ptlc-nom-early-handoff-review-subject-check-v1",
        "source_and_native_receipts": "MATCHED",
        "original_streams": "MATCHED" if roots else "NOT_SUPPLIED",
        "verified_native_dependency_graph": dependency["dependency_graph"] if roots else None,
        "dependency_inputs": "MATCHED" if dependency_inputs is not None else "NOT_SUPPLIED",
        "reports": results,
        "independent_review": "NOT_ESTABLISHED",
        "application_core": "NO_GO",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--object-root", type=Path, action="append", default=[])
    parser.add_argument("--dependency-inputs", type=Path)
    args = parser.parse_args()
    try:
        raw = read_file(SUBJECT)
        result = check(args.engine, args.core, json.loads(raw), args.object_root, args.dependency_inputs)
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, IndexError, subprocess.TimeoutExpired) as error:
        reason = str(error) if type(error) is ValueError else "Verification input unavailable or invalid"
        parser.exit(1, reason + "\n")
    result["subject_sha256"] = sha256(raw)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
