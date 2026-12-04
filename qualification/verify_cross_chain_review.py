#!/usr/bin/env python3
"""Check a frozen offline review subject and, optionally, its retained native streams."""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path, PurePosixPath

from cargo_graph import canonical_json, fingerprint, normalized_graph


PACKAGE = Path(__file__).resolve().with_name("cross-chain-review-v1.json")
SUBJECTS = {
    "cross-chain": (PACKAGE, "ptlc-cross-chain-review-subject-v1", "ptlc-cross-chain-review-subject-check-v1"),
    "nom-recovery-delta": (
        PACKAGE.with_name("nom-recovery-delta-v1.json"),
        "ptlc-nom-recovery-delta-subject-v1",
        "ptlc-nom-recovery-delta-subject-check-v1",
    ),
}
HEX_SHA256 = re.compile(r"[0-9a-f]{64}")
BEGIN = re.compile(r"running (\d+) tests?")
PASS = re.compile(r"test (\S+) \.\.\. ok")
HARNESS = re.compile(
    r"test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in [\d.]+s",
)
MAX_BYTES = 2 * 1024 * 1024


def require(condition, diagnostic):
    if not condition:
        raise ValueError(diagnostic)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def safe_relative(name):
    path = PurePosixPath(name)
    require(path.parts and path.as_posix() == name and not path.is_absolute()
            and ".." not in path.parts and "\\" not in name, "Unsafe subject path")
    return name


def git(checkout, *args):
    result = subprocess.run(
        ["git", "--no-lazy-fetch", "--no-replace-objects", "-C", str(checkout), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=30,
    )
    require(result.returncode == 0 and len(result.stdout) <= MAX_BYTES, "Pinned Git object unavailable")
    return result.stdout


def read_blob(checkout, revision, path):
    return git(checkout, "show", f"{revision}:{safe_relative(path)}")


def read_file(path, limit=MAX_BYTES):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, "Verification input requires a bounded regular file")
        data = stream.read(limit + 1)
    require(len(data) == info.st_size, "Verification input size changed")
    return data


def verify_receipts(engine, subject):
    evidence_revision = subject["evidence_revision"]
    previous = None
    last = None
    for row in subject["native_receipts"]:
        raw = read_blob(engine, evidence_revision, row["path"])
        require(sha256(raw) == row["sha256"], "Native receipt digest differs")
        last = json.loads(raw)
        require(
            last["result"] == "PASS" and last["actual_exit"] == 0 and last["output_complete"] is True,
            "Native receipt lacks a complete successful test result",
        )
        if previous is not None:
            require(last["previous_native_evidence_sha256"] == previous, "Native receipt chain differs")
        previous = row["sha256"]
    require(last is not None, "Native receipt chain is empty")
    return last


def verify_delta_bindings(engine, subject):
    """Bind each report to the Git tree executed before its own evidence commit."""
    evidence_revision = subject["evidence_revision"]
    receipts = subject["native_receipts"]
    require(receipts[-1]["revision"] == evidence_revision, "Terminal receipt revision differs")
    revisions = git(engine, "rev-list", "--first-parent", evidence_revision, "--not", receipts[0]["revision"] + "^")
    ancestry = {revision: index for index, revision in enumerate(revisions.decode("ascii").splitlines())}
    previous = len(ancestry)
    for row in receipts:
        revision = row["revision"]
        position = ancestry.get(revision)
        require(position is not None and position < previous, "Receipt revisions are not ordered on the selected history")
        raw = read_blob(engine, revision, row["path"])
        require(sha256(raw) == row["sha256"], "Receipt differs at its original evidence revision")
        report = json.loads(raw)
        parent = git(engine, "rev-parse", revision + "^").decode("ascii").strip()
        require(parent == report["engine_revision"], "Receipt does not follow the executed source")
        tree = git(engine, "rev-parse", parent + "^{tree}").decode("ascii").strip()
        changed = git(engine, "diff-tree", "--no-commit-id", "--name-only", "-r", revision).decode("utf-8").splitlines()
        require(changed == [row["path"]] and tree == report["engine_tree"], "Executed source tree binding differs")
        require(
            report["core_source_revision"] == subject["core_revision"] and report["core_tree"] == subject["core_tree"]
            and report["target"] == subject["target"] and report["dependency_graph"] == subject["dependency_graph"]
            and report["portable_lock_sha256"] == subject["workspace_files_sha256"]["qualification/Cargo.workspace.lock"],
            "Receipt changes the selected verification environment",
        )
        previous = position


def delta_dependency_inputs(engine, subject):
    pin = subject["dependency_input_manifest"]
    raw = read_blob(engine, subject["evidence_revision"], pin["path"])
    require(sha256(raw) == pin["sha256"], "Shared dependency inventory digest differs")
    dependency = json.loads(raw)
    require(dependency["schema"] == "ptlc-cross-chain-review-subject-v1", "Shared dependency inventory schema differs")
    for key in ("dependency_graph", "target", "workspace_files_sha256"):
        require(dependency[key] == subject[key], "Shared dependency inventory target or lock differs")
    return dependency


def verify_source(engine, core, subject, report):
    engine_revision = subject["engine_revision"]
    core_revision = subject["core_revision"]
    require(report["engine_revision"] == engine_revision and report["core_source_revision"] == core_revision,
            "Executed source revisions differ")
    for checkout, revision, label in ((engine, engine_revision, "engine"), (core, core_revision, "core")):
        tree = git(checkout, "rev-parse", revision + "^{tree}").decode("ascii").strip()
        require(tree == subject[label + "_tree"] == report[label + "_tree"], "Executed source tree differs")

    paths = git(engine, "ls-tree", "-rz", "--name-only", engine_revision, "--", "Cargo.toml", "src", "tests", "fixtures")
    expected = report["engine_source_sha256"]
    covered = set(paths.decode("utf-8").rstrip("\0").split("\0"))
    require(covered == set(expected), "Native source inventory is incomplete")
    for path, digest in expected.items():
        require(sha256(read_blob(engine, engine_revision, path)) == digest, "Native source blob differs")

    for path, digest in subject["workspace_files_sha256"].items():
        require(sha256(read_blob(engine, engine_revision, path)) == digest, "Portable workspace file differs")
    require(sha256(read_blob(engine, subject["evidence_revision"], "evidence/portable-cargo-resolution.json"))
            == report["portable_seed_sha256"], "Portable seed receipt differs")
    require(report["portable_lock_sha256"] == subject["workspace_files_sha256"]["qualification/Cargo.workspace.lock"]
            and report["dependency_graph"] == subject["dependency_graph"] and report["target"] == subject["target"],
            "Selected dependency or target binding differs")


def test_membership(content):
    harnesses = []
    declared = None
    names = []
    for line in content.splitlines():
        if match := BEGIN.fullmatch(line):
            require(declared is None, "Native harness summary is missing")
            declared = int(match[1])
        elif line.startswith("test "):
            if line.startswith("test result:"):
                match = HARNESS.fullmatch(line)
                require(match and declared == len(names) == int(match[1]), "Native harness did not pass completely")
                harnesses.append(sorted(names))
                names = []
                declared = None
            else:
                match = PASS.fullmatch(line)
                require(match and declared is not None, "Native case did not pass in a declared harness")
                names.append(match[1])
    require(declared is None and harnesses, "Native test output is incomplete")
    tests = [name for harness in harnesses for name in harness]
    require(len(tests) == len(set(tests)), "Duplicate native test identity")
    return {
        "case_count": len(tests),
        "harness_count": len(harnesses),
        "harness_membership_sha256": sha256(canonical_json(sorted(harnesses)).encode("ascii")),
    }, set(tests)


def verify_streams(subject, report, stdout, stderr):
    require(sha256(stdout) == report["stdout_sha256"] and sha256(stderr) == report["stderr_sha256"],
            "Original native stream digest differs")
    content = stdout.decode("ascii")
    lines = content.splitlines()
    require(lines[-1] == "portable_native_cargo_exit=0", "Original Cargo exit marker is missing")
    meta = json.loads(lines[0])
    require(meta["lock_sha256"] == report["portable_lock_sha256"] and meta["locked"] == report["dependency_graph"],
            "Original stream dependency binding differs")
    membership, tests = test_membership(content)
    require(membership == subject["native_test_membership"], "Original native test coverage differs")
    require(set(report["added_cases"] + report["extended_cases"]) <= tests, "Required native test identity is absent")
    return membership["harness_count"]


def verify_reproduction(subject, metadata, lock, stdout, cargo_exit):
    require(cargo_exit == 0, "Reproduction Cargo exit differs")
    require(sha256(lock) == subject["workspace_files_sha256"]["qualification/Cargo.workspace.lock"],
            "Reproduction lockfile differs")
    graph = fingerprint(normalized_graph(json.loads(metadata)))
    require(graph == subject["dependency_graph"], "Reproduction dependency graph differs")
    membership, _ = test_membership(stdout.decode("ascii"))
    require(membership == subject["native_test_membership"], "Reproduction native test coverage differs")
    return membership


def verify_dependency_inputs(subject, read_registry, read_vendor):
    for name, digest in subject["registry_sha256"].items():
        require(HEX_SHA256.fullmatch(digest) and sha256(read_registry(safe_relative(name))) == digest,
                "Registry input digest differs")
    for name, pin in subject["vendor_archives"].items():
        suffix = pin["format"]
        require(suffix in {"crate", "zip"} and HEX_SHA256.fullmatch(pin["sha256"]), "Invalid vendor archive pin")
        filename = safe_relative(name + "." + suffix)
        require(sha256(read_vendor(filename)) == pin["sha256"], "Vendor archive digest differs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subject", choices=tuple(SUBJECTS), default="cross-chain")
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--stdout", type=Path)
    parser.add_argument("--stderr", type=Path)
    parser.add_argument("--dependency-inputs", type=Path)
    parser.add_argument("--reproduction-metadata", type=Path)
    parser.add_argument("--reproduction-lockfile", type=Path)
    parser.add_argument("--reproduction-stdout", type=Path)
    parser.add_argument("--reproduction-exit", type=int)
    args = parser.parse_args()
    if (args.stdout is None) != (args.stderr is None):
        parser.error("Supply both original streams or neither")
    reproduction = (args.reproduction_metadata, args.reproduction_lockfile, args.reproduction_stdout, args.reproduction_exit)
    any_reproduction = any(item is not None for item in reproduction)
    if any_reproduction and any(item is None for item in reproduction):
        parser.error("Supply reproduction metadata, lockfile, stdout and exit together")
    try:
        package, schema, check_schema = SUBJECTS[args.subject]
        subject = json.loads(read_file(package))
        require(subject["schema"] == schema, "Review subject schema differs")
        report = verify_receipts(args.engine, subject)
        verify_source(args.engine, args.core, subject, report)
        dependency = subject
        if args.subject == "nom-recovery-delta":
            verify_delta_bindings(args.engine, subject)
            dependency = delta_dependency_inputs(args.engine, subject)
        require(report["case_count"] == report["engine_case_count"] + report["core_case_count"]
                and report["case_count"] == subject["native_case_count"]
                and report["case_count"] == subject["native_test_membership"]["case_count"],
                "Native case counts differ")
        harnesses = verify_streams(subject, report, read_file(args.stdout), read_file(args.stderr)) if args.stdout else None
        reproduced = verify_reproduction(
            subject, read_file(args.reproduction_metadata), read_file(args.reproduction_lockfile),
            read_file(args.reproduction_stdout), args.reproduction_exit,
        ) if any_reproduction else None
        if args.dependency_inputs:
            verify_dependency_inputs(
                dependency,
                lambda name: read_file(args.dependency_inputs / "registry" / name, 16 * 1024 * 1024),
                lambda name: read_file(args.dependency_inputs / "vendor" / name, 16 * 1024 * 1024),
            )
    except (OSError, UnicodeError, ValueError, KeyError, IndexError, subprocess.TimeoutExpired) as error:
        diagnostic = str(error) if type(error) is ValueError else "Verification input unavailable or invalid"
        parser.exit(1, diagnostic + "\n")
    print(json.dumps({
        "schema": check_schema,
        "source_and_native_receipt_chain": "MATCHED",
        "native_receipts": len(subject["native_receipts"]),
        "engine_source_files": len(report["engine_source_sha256"]),
        "reported_native_cases": report["case_count"],
        "original_streams": "MATCHED" if harnesses is not None else "NOT_SUPPLIED",
        "original_native_harnesses": harnesses,
        "reproduction_output": "MATCHED" if reproduced is not None else "NOT_SUPPLIED",
        "reproduction_test_membership": reproduced,
        "dependency_inputs": "MATCHED" if args.dependency_inputs else "NOT_SUPPLIED",
        "independent_review": "NOT_ESTABLISHED",
        "application_core": "NO_GO",
    }, sort_keys=True))


if __name__ == "__main__":
    main()
