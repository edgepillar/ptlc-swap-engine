#!/usr/bin/env python3
"""Verify the retained rejection comparison and head-review evidence."""

import argparse
import json
import subprocess
from pathlib import Path

from verify_cross_chain_review import read_blob, read_file, require, sha256
from verify_nom_early_handoff import (
    GIT_ID, SUBJECT_V2, check as check_v2, check_command, check_compiled_harnesses,
    check_projection, check_restored_inputs, check_selected_harness, read_stream, text_git,
)
from verify_nom_native_linux import verify_guest


SUBJECT = Path(__file__).with_name("nom-early-handoff-review-v3.json")
SCHEMA = "ptlc-nom-early-handoff-review-subject-v3"


def checked_report(engine, head, pin):
    revision = pin["revision"]
    require(GIT_ID.fullmatch(revision), "Invalid report revision")
    raw = read_blob(engine, revision, pin["path"])
    require(sha256(raw) == pin["sha256"] and raw == read_blob(engine, head, pin["path"]),
            "Pinned report bytes differ")
    report = json.loads(raw)
    require(report["schema"] == pin["schema"] and report["application_core"] == "NO_GO"
            and report["independent_review"] == "NOT_ESTABLISHED", "Pinned report boundary differs")
    return report


def test_membership(tests):
    require(all(isinstance(names, list) and names for names in tests.values()), "Empty native harness selection")
    cases = {(harness, name) for harness, names in tests.items() for name in names}
    require(len(cases) == sum(map(len, tests.values())), "Repeated native test")
    return cases


def check_native(engine, head, pin, previous_revision, previous_tests, base, roots):
    report = checked_report(engine, head, pin)
    revision = pin["revision"]
    require(text_git(engine, "rev-parse", revision + "^") == previous_revision
            and report["source_revisions"] == {"ptlc-swap-engine": previous_revision,
                                              "ptlc-crypto-core": base["core_revision"]},
            "Native candidate ancestry differs")
    check_projection(engine, revision, previous_revision, report["candidate_files_sha256"])
    lock = base["workspace_files_sha256"]["qualification/Cargo.workspace.lock"]
    require(report["workspace_lock_sha256"] == lock and report["target"] == base["target"]
            and report["rust_version"] == "1.100.0", "Native candidate lock or platform differs")
    tests = report["tests"]
    added = (pin["harness"], pin["added_case"])
    before = test_membership(previous_tests)
    require(tests.keys() == previous_tests.keys() and added not in before
            and test_membership(tests) == before | {added}, "Native test increment differs")
    commands = report["commands"]
    require(commands.keys() == {"restore", "build", *tests}, "Native command membership differs")
    for command in commands.values():
        check_command(command)
    prior = report.get("prior_failed_build")
    require((prior is not None) == pin["prior_failed_build"], "Prior build selection differs")
    if prior is not None:
        check_command(prior, expected_exit=101)
    if roots:
        for command in commands.values():
            read_stream(roots, command["stderr"])
        check_restored_inputs(read_stream(roots, commands["restore"]["stdout"]), lock)
        check_compiled_harnesses(read_stream(roots, commands["build"]["stdout"]), tests)
        for harness, expected in tests.items():
            check_selected_harness(read_stream(roots, commands[harness]["stdout"]), expected)
        if prior is not None:
            for stream in ("stdout", "stderr"):
                read_stream(roots, prior[stream])
    return {"revision": revision, "selected_cases": len(before) + 1, "target": report["target"],
            "original_streams": "MATCHED" if roots else "NOT_SUPPLIED"}, tests


def check_linux_baseline(engine, head, pin, base, terminal, graph, roots):
    report = checked_report(engine, head, pin)
    require(report["subject_revisions"] == {"ptlc-swap-engine": base["engine_revision"],
                                          "ptlc-crypto-core": base["core_revision"]},
            "Linux baseline source differs")
    check_projection(engine, pin["revision"], base["engine_revision"], {})
    require(report["compiler_host"] == "aarch64-unknown-linux-musl"
            and report["workspace_lock_sha256"] == base["workspace_files_sha256"]["qualification/Cargo.workspace.lock"]
            and report["target_graph"] == graph and test_membership(report["tests"]) == test_membership(terminal["tests"]),
            "Linux baseline selection differs")
    command = report["command"]
    check_command(command)
    if roots:
        verify_guest(read_stream(roots, command["stdout"]).decode("utf-8").replace("\r", ""), report)
        read_stream(roots, command["stderr"])
    return {"tested_engine_revision": base["engine_revision"], "selected_cases": len(test_membership(report["tests"])),
            "target": report["compiler_host"], "original_success_streams": "MATCHED" if roots else "NOT_SUPPLIED"}


def check(engine, core, subject, roots, linux_roots=(), dependency_inputs=None):
    require(subject["schema"] == SCHEMA and subject["application_core"] == "NO_GO"
            and subject["independent_review"] == "NOT_ESTABLISHED", "Review subject boundary differs")
    head = subject["engine_revision"]
    require(GIT_ID.fullmatch(head) and text_git(engine, "rev-parse", head + "^{tree}") == subject["engine_tree"],
            "Follow-on engine tree differs")
    base_raw = read_blob(engine, head, f"qualification/{SUBJECT_V2.name}")
    require(sha256(base_raw) == subject["base_subject_sha256"], "Base subject digest differs")
    base = json.loads(base_raw)
    require(base["schema"] == "ptlc-nom-early-handoff-review-subject-v2", "Base subject version differs")
    baseline = check_v2(engine, core, base, roots, dependency_inputs)
    for path, digest in base["workspace_files_sha256"].items():
        require(sha256(read_blob(engine, head, path)) == digest, "Follow-on workspace input differs")
    last = base["reports"][-1]
    terminal = json.loads(read_blob(engine, last["revision"], last["path"]))
    linux = check_linux_baseline(engine, head, subject["linux_baseline"], base, terminal, terminal["dependency_graph"], linux_roots)
    rows = subject["reports"]
    require(len(rows) == 2 and rows[-1]["revision"] == head, "Follow-on report selection differs")
    previous_revision = subject["linux_baseline"]["revision"]
    tests = terminal["tests"]
    reports = []
    for pin in rows:
        result, tests = check_native(engine, head, pin, previous_revision, tests, base, roots)
        reports.append(result)
        previous_revision = pin["revision"]
    return {"schema": "ptlc-nom-early-handoff-review-subject-check-v3", "base": baseline,
            "follow_on": reports, "linux_baseline": linux,
            "independent_review": "NOT_ESTABLISHED", "application_core": "NO_GO"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--object-root", action="append", type=Path, default=[])
    parser.add_argument("--linux-object-root", action="append", type=Path, default=[])
    parser.add_argument("--dependency-inputs", type=Path)
    args = parser.parse_args()
    try:
        raw = read_file(SUBJECT)
        result = check(args.engine, args.core, json.loads(raw), args.object_root, args.linux_object_root,
                       args.dependency_inputs)
    except (OSError, UnicodeError, ValueError, TypeError, AttributeError, KeyError, IndexError, subprocess.TimeoutExpired) as error:
        reason = str(error) if type(error) is ValueError else "Verification input unavailable or invalid"
        parser.exit(1, reason + "\n")
    result["subject_sha256"] = sha256(raw)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
