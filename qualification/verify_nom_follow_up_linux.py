#!/usr/bin/env python3
"""Verify the NoM follow-up source overlay and original Linux guest output."""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import stat
import subprocess
from pathlib import Path

from cargo_graph import fingerprint, normalized_graph
from verify_cross_chain_review import HEX_SHA256, git, read_blob, read_file, require, safe_relative, sha256
from verify_nom_early_handoff import (
    GIT_ID, check_command, check_compiled_harnesses, check_projection,
    check_restored_inputs, check_selected_harness, read_stream,
)
from verify_nom_native_linux import HARNESS_STAGES, verify_guest


ENGINE = Path(__file__).resolve().parent.parent
MAX_UNPACKED_OVERLAY = 8 * 1024 * 1024
MANIFESTS = {
    "Cargo.lock": "Cargo.workspace.lock",
    "Cargo.toml": "Cargo.workspace.toml",
    "ptlc-crypto-core/Cargo.toml": "ptlc-crypto-core.Cargo.toml",
}
ENGINE_AND_CORE_STAGES = {
    **HARNESS_STAGES,
    "nom_original": "TESTS_NOM_ORIGINAL",
    "nom_send": "TESTS_NOM_SEND",
    "nom_unlock": "TESTS_NOM_UNLOCK",
}
RECEIPT_SCOPES = (
    "handoff-receipt-link", "handoff-receipt-policy", "handoff-receipt-replay", "handoff-outcome", "handoff-preflight",
    "handoff-selection-record", "handoff-selection-inspection", "recorded-handoff-comparison",
    "retained-handoff-outcome", "retained-handoff-reconciliation",
)


def workspace_files(engine, core, revisions):
    engine_revision = revisions["ptlc-swap-engine"]
    require(all(GIT_ID.fullmatch(rev) for rev in revisions.values()), "Invalid Linux source revision")
    selected = {
        path: read_blob(engine, engine_revision, f"qualification/{leaf}")
        for path, leaf in MANIFESTS.items()
    }
    for name, checkout, roots in (
        ("ptlc-swap-engine", engine, ("Cargo.toml", "src", "tests", "fixtures")),
        ("ptlc-crypto-core", core, ("src", "tests", "worker")),
    ):
        revision = revisions[name]
        tree = git(checkout, "ls-tree", "-r", "-z", revision, "--", *roots)
        require(tree.endswith(b"\0"), "Missing Linux source tree")
        for entry in tree[:-1].split(b"\0"):
            metadata, leaf = entry.split(b"\t")
            mode, kind, _ = metadata.split()
            require(mode in (b"100644", b"100755") and kind == b"blob",
                    "Unsupported Linux source entry")
            path = safe_relative(leaf.decode("ascii"))
            selected[f"{name}/{path}"] = read_blob(checkout, revision, path)
    return selected


def unpack_overlay(compressed):
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
        raw = stream.read(MAX_UNPACKED_OVERLAY + 1)
    require(len(raw) <= MAX_UNPACKED_OVERLAY, "Linux source overlay exceeds bound")
    offset = 0
    entries = {}
    seen = set()
    while offset + 110 <= len(raw):
        header = raw[offset:offset + 110]
        require(header[:6] == b"070701", "Linux source overlay header differs")
        mode = int(header[14:22], 16)
        size = int(header[54:62], 16)
        name_size = int(header[94:102], 16)
        start = offset + 110
        entry = raw[start:start + name_size]
        require(len(entry) == name_size and entry.endswith(b"\0"), "Incomplete Linux overlay name")
        name = safe_relative(entry[:-1].decode("ascii"))
        require(name not in seen, "Duplicate Linux overlay entry")
        seen.add(name)
        start = (start + name_size + 3) & ~3
        data = raw[start:start + size]
        offset = (start + size + 3) & ~3
        require(len(data) == size and offset <= len(raw), "Incomplete Linux overlay member")
        if name == "TRAILER!!!":
            require(not size and not raw[offset:].strip(b"\0"), "Unexpected Linux overlay trailer")
            return entries
        if stat.S_ISREG(mode):
            entries[name] = data
        else:
            require(stat.S_ISDIR(mode) and not size, "Unexpected Linux overlay member type")
    raise ValueError("Missing Linux overlay trailer")


def source_inventory(files):
    return b"".join(f"{sha256(raw)}  {name}\n".encode("ascii") for name, raw in sorted(files.items()))


def verify_source_overlay(compressed, expected, init_sha256):
    files = unpack_overlay(compressed)
    manifest = source_inventory(expected)
    require(files.pop("ptlc/source.sha256") == manifest, "Linux source inventory differs")
    require(sha256(files.pop("init")) == init_sha256, "Linux follow-up guest init digest differs")
    require(files == {f"ptlc/current/workspace/{name}": raw for name, raw in expected.items()},
            "Linux follow-up selected workspace differs")
    return manifest


def verify_boot_capsule(object_roots, base_sha256, base_size, overlay, selected_sha256):
    require(HEX_SHA256.fullmatch(base_sha256) and 0 < base_size <= 440 * 1024 * 1024,
            "Invalid Linux base capsule pin")
    for root in object_roots:
        try:
            fd = os.open(root / base_sha256, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            continue
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_size == base_size,
                    "Linux base capsule file or size differs")
            digest = hashlib.sha256()
            remaining = base_size
            while remaining:
                block = stream.read(min(remaining, 1024 * 1024))
                require(block, "Incomplete Linux base capsule")
                digest.update(block)
                remaining -= len(block)
            require(not stream.read(1) and digest.hexdigest() == base_sha256,
                    "Linux base capsule digest differs")
        digest.update(overlay)
        require(digest.hexdigest() == selected_sha256, "Layered Linux boot image digest differs")
        return
    raise ValueError("Original Linux base capsule is missing")


def verify_archived_run(object_roots, engine, core, selected, older, expected_lock,
                        harness_stages=HARNESS_STAGES, compiled_harnesses=None):
    media = selected["boot_media"]
    require(media["base_capsule_sha256"] == older["boot_media"]["read_only_capsule_sha256"]
            and media["kernel_sha256"] == older["guest_kernel_sha256"], "Linux follow-up boot inputs differ")
    size = media["initramfs_bytes"] - older["boot_media"]["initramfs_bytes"]
    require(size > 0, "Linux source overlay size differs")
    compressed = read_stream(object_roots, {"sha256": media["source_overlay_sha256"], "bytes": size})
    verify_boot_capsule(object_roots, media["base_capsule_sha256"], older["boot_media"]["initramfs_bytes"],
                        compressed, media["initramfs_sha256"])
    expected = workspace_files(engine, core, selected["subject_revisions"])
    require(sha256(expected["Cargo.lock"]) == selected["workspace_lock_sha256"]
            == expected_lock, "Linux follow-up lock differs")
    manifest = verify_source_overlay(compressed, expected, media["guest_init_sha256"])
    if "source_manifest_sha256" in selected:
        require(selected["source_manifest_sha256"] == sha256(manifest)
                and selected["source_manifest_bytes"] == len(manifest), "Linux source inventory pin differs")
    require(read_stream(object_roots, {"sha256": sha256(manifest), "bytes": len(manifest)}) == manifest,
            "Linux follow-up retained manifest differs")

    command = selected["command"]
    check_command(command)
    read_stream(object_roots, command["stderr"])
    output = read_stream(object_roots, command["stdout"]).decode("utf-8").replace("\r", "")
    require(re.findall(r"^PTLC_NATIVE_SOURCE ([0-9a-f]{64})$", output, re.M) == [sha256(manifest)],
            "Linux follow-up guest source check differs")
    verify_guest(output, selected, harness_stages, compiled_harnesses)
    if "prior_deadline" in selected:
        prior = selected["prior_deadline"]
        attempt = prior["command"]
        check_command(attempt, expected_exit=1)
        stderr = read_stream(object_roots, attempt["stderr"])
        stdout = read_stream(object_roots, attempt["stdout"])
        require(prior["guest_exit"] is None and b"PTLC_NATIVE_DONE " not in stdout
                and b"TimeoutExpired" in stderr, "Prior Linux deadline evidence differs")
    return {"application_core": "NO_GO", "independent_review": "NOT_ESTABLISHED",
            "original_linux_streams": "MATCHED", "source_files": len(expected),
            "tests": sum(map(len, selected["tests"].values()))}


def check(object_roots, engine, core):
    evidence = engine / "evidence"
    selected = json.loads(read_file(evidence / "nom-handoff-follow-up-native-linux-arm64.json"))
    require(selected["schema"] == "ptlc-nom-handoff-follow-up-native-linux-arm64-v1"
            and selected["application_core"] == "NO_GO"
            and selected["independent_review"] == "NOT_ESTABLISHED", "Linux follow-up scope differs")
    older = json.loads(read_file(evidence / "nom-early-handoff-native-linux-arm64.json"))
    sender_raw = read_file(evidence / "nom-handoff-sender-check-native.json")
    reinclusion_raw = read_file(evidence / "nom-short-confirmation-reinclusion-native.json")
    require(sha256(sender_raw) == selected["macos_sender_record_sha256"]
            and sha256(reinclusion_raw) == selected["macos_reinclusion_record_sha256"],
            "Linux follow-up selection digest differs")
    sender = json.loads(sender_raw)
    reinclusion = json.loads(reinclusion_raw)
    require(selected["tests"].keys() == sender["tests"].keys() == reinclusion["tests"].keys()
            and all(sorted(set(sender["tests"][harness] + reinclusion["tests"][harness])) == tests
                    for harness, tests in selected["tests"].items()), "Linux follow-up test selection differs")
    revisions = selected["subject_revisions"]
    require(set(revisions) == {"ptlc-swap-engine", "ptlc-crypto-core"}
            and all(GIT_ID.fullmatch(rev) for rev in revisions.values())
            and revisions["ptlc-crypto-core"] == reinclusion["source_revisions"]["ptlc-crypto-core"],
            "Linux follow-up revision selection differs")
    engine_revision = revisions["ptlc-swap-engine"]
    require(git(engine, "rev-parse", f"{engine_revision}^").decode("ascii").strip()
            == reinclusion["source_revisions"]["ptlc-swap-engine"]
            and all(sha256(read_blob(engine, engine_revision, leaf)) == digest
                    for leaf, digest in reinclusion["candidate_files_sha256"].items()),
            "Linux follow-up candidate projection differs")
    require(selected["target_graph"] == older["target_graph"] == reinclusion["dependency_graph"],
            "Linux follow-up dependency graph differs")
    return verify_archived_run(object_roots, engine, core, selected, older, reinclusion["workspace_lock_sha256"])


def check_momentum_archive(object_roots, engine, core, *, evidence_revision=None):
    path = "evidence/nom-momentum-archive-native.json"
    linux_path = "evidence/nom-momentum-archive-native-linux-arm64.json"
    if evidence_revision is None:
        linux_raw = read_file(engine / linux_path)
        mac_record = read_file(engine / path)
    else:
        require(not object_roots and GIT_ID.fullmatch(evidence_revision), "Invalid momentum archive evidence revision")
        linux_raw = read_blob(engine, evidence_revision, linux_path)
        mac_record = read_blob(engine, evidence_revision, path)
    selected = json.loads(linux_raw)
    require(selected["schema"] == "ptlc-nom-momentum-archive-native-linux-arm64-v1"
            and selected["application_core"] == "NO_GO"
            and selected["independent_review"] == "NOT_ESTABLISHED", "Momentum archive review scope differs")
    revisions = selected["subject_revisions"]
    require(set(revisions) == {"ptlc-swap-engine", "ptlc-crypto-core"}
            and all(GIT_ID.fullmatch(rev) for rev in revisions.values()), "Invalid momentum archive source revisions")
    revision = revisions["ptlc-swap-engine"]
    mac_raw = read_blob(engine, revision, path)
    require(mac_raw == mac_record and sha256(mac_raw) == selected["macos_momentum_archive_record_sha256"],
            "macOS momentum archive receipt differs")
    mac = json.loads(mac_raw)
    require(mac["schema"] == "ptlc-nom-momentum-archive-native-v1"
            and mac["base_revisions"]["ptlc-crypto-core"] == revisions["ptlc-crypto-core"]
            and GIT_ID.fullmatch(mac["base_revisions"]["ptlc-swap-engine"]), "Momentum archive source pins differ")
    base = mac["base_revisions"]["ptlc-swap-engine"]
    require(git(engine, "rev-parse", revision + "^").decode("ascii").strip() == base,
            "Momentum archive source parent differs")
    check_projection(engine, revision, base, mac["candidate_files_sha256"])
    harnesses = {name: HARNESS_STAGES[name] for name in ("ptlc_swap_engine", "review_cli")}
    require(selected["tests"] == mac["tests"] and selected["tests"].keys() == harnesses.keys()
            and selected["compiled_harnesses"] == sorted(harnesses), "Momentum archive test selection differs")

    if evidence_revision is not None:
        require(git(engine, "merge-base", revision, evidence_revision).decode("ascii").strip() == revision,
                "Momentum archive evidence does not contain the tested source")
        expected = workspace_files(engine, core, revisions)
        manifest = source_inventory(expected)
        require(len(manifest) == selected["source_manifest_bytes"]
                and sha256(manifest) == selected["source_manifest_sha256"], "Linux source inventory pin differs")
        require(sha256(expected["Cargo.lock"]) == selected["workspace_lock_sha256"] == mac["workspace_lock_sha256"],
                "Linux follow-up lock differs")
        check_command(selected["command"])
        check_command(selected["boot_assembly_command"])
        return {"application_core": "NO_GO", "independent_review": "NOT_ESTABLISHED",
                "evidence_revision": evidence_revision, "subject_revisions": revisions,
                "source_inventory": "MATCHED", "source_files": len(expected), "original_linux_streams": "NOT_SUPPLIED",
                "reported_linux_tests": sum(map(len, selected["tests"].values()))}

    older = json.loads(read_blob(engine, revision, "evidence/nom-early-handoff-native-linux-arm64.json"))
    media = selected["boot_media"]
    kernel_size = selected["kernel_bytes"]
    require(media["kernel_sha256"] == older["guest_kernel_sha256"]
            and all(HEX_SHA256.fullmatch(media[name]) for name in ("kernel_sha256", "source_overlay_sha256"))
            and type(kernel_size) is int and 0 < kernel_size < 16 * 1024 * 1024, "Momentum archive boot inputs differ")
    read_stream(object_roots, {"sha256": media["kernel_sha256"], "bytes": kernel_size})
    assembly = selected["boot_assembly_command"]
    check_command(assembly)
    require(read_stream(object_roots, assembly["stdout"]) == (media["initramfs_sha256"] + "\n").encode("ascii"),
            "Linux boot assembly output differs")
    read_stream(object_roots, assembly["stderr"])
    return verify_archived_run(object_roots, engine, core, selected, older, mac["workspace_lock_sha256"], harnesses)


def check_zero_amount(object_roots, engine, core):
    evidence = engine / "evidence"
    selected = json.loads(read_file(evidence / "nom-zero-amount-native-linux-arm64.json"))
    require(selected["schema"] == "ptlc-nom-zero-amount-native-linux-arm64-v1"
            and selected["application_core"] == "NO_GO"
            and selected["independent_review"] == "NOT_ESTABLISHED", "Linux amount scope differs")
    mac_raw = read_file(evidence / "nom-verified-unlock-amount-native.json")
    previous_raw = read_file(evidence / "nom-handoff-follow-up-native-linux-arm64.json")
    consumers_raw = read_file(core / "evidence/nom-zero-amount-consumers.json")
    require(sha256(mac_raw) == selected["macos_amount_record_sha256"]
            and sha256(previous_raw) == selected["prior_linux_record_sha256"]
            and sha256(consumers_raw) == selected["consumer_record_sha256"], "Linux amount inputs differ")
    mac, previous, consumers = map(json.loads, (mac_raw, previous_raw, consumers_raw))
    revisions = selected["subject_revisions"]
    require(set(revisions) == {"ptlc-swap-engine", "ptlc-crypto-core"}
            and all(GIT_ID.fullmatch(rev) for rev in revisions.values())
            and revisions["ptlc-crypto-core"] == mac["verified_core_revision"] == consumers["subject_revision"],
            "Linux amount revision selection differs")
    inspected = selected["inspected_core_head"]
    require(GIT_ID.fullmatch(inspected)
            and not git(core, "diff-tree", "-r", "--name-only", revisions["ptlc-crypto-core"], inspected,
                        "--", "Cargo.toml", "src", "tests", "worker").strip(),
            "Inspected core head differs from the tested sources")
    for label, checkout in (("ptlc-swap-engine", engine), ("ptlc-crypto-core", core)):
        revision = revisions[label]
        require(git(checkout, "rev-parse", f"{revision}^").decode("ascii").strip() == mac["source_revisions"][label]
                and all(sha256(read_blob(checkout, revision, leaf)) == digest
                        for leaf, digest in mac["candidate_files_sha256"][label].items()),
                "Linux amount candidate projection differs")

    tests = {key: sorted(names) for key, names in previous["tests"].items()}
    tests["ptlc_swap_engine"] = sorted(set(tests["ptlc_swap_engine"] + mac["tests"]["ptlc-swap-engine"]))
    core_tests = mac["tests"]["ptlc-crypto-core"]
    require(len(core_tests) == 12, "Unexpected core test selection")
    for index, name in enumerate(("nom_original", "nom_send", "nom_unlock")):
        tests[name] = sorted(core_tests[4 * index:4 * (index + 1)])
    compiled = sorted([*tests, "ptlc_crypto_core"])
    require(selected["tests"] == tests and selected["compiled_harnesses"] == compiled,
            "Linux amount test selection differs")
    require(selected["target_graph"] == mac["dependency_graph"] == previous["target_graph"],
            "Linux amount dependency graph differs")
    older = json.loads(read_file(evidence / "nom-early-handoff-native-linux-arm64.json"))
    return verify_archived_run(object_roots, engine, core, selected, older, mac["workspace_lock_sha256"],
                               ENGINE_AND_CORE_STAGES, compiled)


def check_handoff_receipt_macos(object_roots, engine, revision, report, *, scope):
    require(report["schema"] == f"ptlc-nom-{scope}-native-v1"
            and report["target"] == "aarch64-apple-darwin"
            and report["application_core"] == "NO_GO", "macOS receipt linkage scope differs")
    manifests = {path: sha256(read_blob(engine, revision, f"qualification/{leaf}"))
                 for path, leaf in MANIFESTS.items()}
    require(manifests.pop("Cargo.lock") == report["workspace_lock_sha256"]
            and manifests == report["staged_manifest_sha256"], "macOS workspace manifests differ")
    tests = report["tests"]
    commands = report["commands"]
    require(tests.keys() == HARNESS_STAGES.keys()
            and commands.keys() == {"restore-pinned-inputs", "metadata", "build", *tests},
            "macOS receipt linkage command selection differs")
    for command in commands.values():
        check_command(command)
    prior = report.get("prior_failed_build")
    if prior is not None:
        check_command(prior, expected_exit=101)
    failed_test = report.get("prior_failed_test")
    if failed_test is not None:
        require(failed_test["name"] in tests["review_cli"]
                and HEX_SHA256.fullmatch(failed_test["test_input_sha256"])
                and failed_test["test_input_sha256"] != report["candidate_files_sha256"]["tests/review_cli.rs"],
                "Earlier failed test input differs")
        check_command(failed_test["command"], expected_exit=101)
    if not object_roots:
        result = {"original_macos_streams": "NOT_SUPPLIED", "reported_macos_tests": sum(map(len, tests.values()))}
        if prior is not None:
            result["prior_failed_build_streams"] = "NOT_SUPPLIED"
        if failed_test is not None:
            result["prior_failed_test_streams"] = "NOT_SUPPLIED"
        return result
    streams = {}
    for name, command in commands.items():
        read_stream(object_roots, command["stderr"])
        streams[name] = read_stream(object_roots, command["stdout"])
    check_restored_inputs(streams["restore-pinned-inputs"], report["workspace_lock_sha256"])
    metadata = json.loads(streams["metadata"])
    require(fingerprint(normalized_graph(metadata)) == report["dependency_graph"],
            "Original macOS dependency graph differs")
    check_compiled_harnesses(streams["build"], tests)
    for name, expected in tests.items():
        check_selected_harness(streams[name], expected)
    result = {"original_macos_streams": "MATCHED", "macos_tests": sum(map(len, tests.values()))}
    if prior is not None:
        read_stream(object_roots, prior["stdout"])
        read_stream(object_roots, prior["stderr"])
        result["prior_failed_build_streams"] = "MATCHED"
    if failed_test is not None:
        command = failed_test["command"]
        read_stream(object_roots, command["stderr"])
        output = read_stream(object_roots, command["stdout"]).decode("utf-8").splitlines()
        require(f'test {failed_test["name"]} ... FAILED' in output
                and any(line.startswith("test result: FAILED.") for line in output),
                "Earlier failed test stream differs")
        result["prior_failed_test_streams"] = "MATCHED"
    return result


def check_selected_handoff(object_roots, engine, core, *, scope="selected-handoff", evidence_revision=None):
    receipt_scope = scope in RECEIPT_SCOPES
    if evidence_revision is not None:
        require(receipt_scope and GIT_ID.fullmatch(evidence_revision),
                "Pinned verification needs an exact receipt evidence revision")

    def read_evidence(name):
        path = f"evidence/{name}"
        if evidence_revision is not None:
            return read_blob(engine, evidence_revision, path)
        return read_file(engine / path)

    baseline = {
        "selected-handoff": "zero-amount",
        "handoff-candidate": "selected-handoff",
        "handoff-entry": "handoff-candidate",
        "short-send-depth": "handoff-entry",
        "capture-short-send-depth": "short-send-depth",
        "handoff-receipt-link": "capture-short-send-depth",
        "handoff-receipt-policy": "handoff-receipt-link",
        "handoff-receipt-replay": "handoff-receipt-policy",
        "handoff-outcome": "handoff-receipt-replay",
        "handoff-preflight": "handoff-outcome",
        "handoff-selection-record": "handoff-preflight",
        "handoff-selection-inspection": "handoff-selection-record",
        "recorded-handoff-comparison": "handoff-selection-inspection",
        "retained-handoff-outcome": "recorded-handoff-comparison",
        "retained-handoff-reconciliation": "retained-handoff-outcome",
    }[scope]
    selected = json.loads(read_evidence(f"nom-{scope}-native-linux-arm64.json"))
    require(selected["schema"] == f"ptlc-nom-{scope}-native-linux-arm64-v1"
            and selected["application_core"] == "NO_GO"
            and selected["independent_review"] == "NOT_ESTABLISHED", "Selected handoff review scope differs")
    mac_name = f"nom-{scope}-native.json"
    mac_raw = read_evidence(mac_name)
    previous_raw = read_evidence(f"nom-{baseline}-native-linux-arm64.json")
    require(sha256(mac_raw) == selected[f"macos_{scope.replace('-', '_')}_record_sha256"]
            and sha256(previous_raw) == selected["previous_linux_record_sha256"],
            "Selected handoff comparison receipts differ")
    mac, previous = map(json.loads, (mac_raw, previous_raw))
    previous_core = (previous["inspected_core_head"] if baseline == "zero-amount"
                     else previous["subject_revisions"]["ptlc-crypto-core"])
    revisions = selected["subject_revisions"]
    require(set(revisions) == {"ptlc-swap-engine", "ptlc-crypto-core"}
            and all(GIT_ID.fullmatch(rev) for rev in revisions.values())
            and revisions["ptlc-crypto-core"] == mac["source_revisions"]["ptlc-crypto-core"]
            == previous_core, "Selected handoff source revisions differ")
    engine_revision = revisions["ptlc-swap-engine"]
    base = mac["source_revisions"]["ptlc-swap-engine"]
    require(git(engine, "rev-parse", f"{engine_revision}^").decode("ascii").strip() == base,
            "Selected handoff candidate parent differs")
    check_projection(engine, engine_revision, base, mac["candidate_files_sha256"])
    previous_engine = previous["subject_revisions"]["ptlc-swap-engine"]
    previous_tested_core = previous["subject_revisions"]["ptlc-crypto-core"]
    require(GIT_ID.fullmatch(previous_engine) and GIT_ID.fullmatch(previous_tested_core),
            "Prior Linux source revision differs")
    require(git(engine, "merge-base", previous_engine, base).decode("ascii").strip() == previous_engine
            and not git(engine, "diff-tree", "-r", "--name-only", previous_engine, base,
                        "--", "Cargo.toml", "src", "tests", "fixtures").strip(),
            "Selected handoff parent differs from the prior Linux test sources")
    require(not git(core, "diff-tree", "-r", "--name-only", previous_tested_core,
                    revisions["ptlc-crypto-core"], "--", "Cargo.toml", "src", "tests", "worker").strip(),
            "Selected handoff core inputs differ from the earlier Linux run")

    require(mac["tests"].keys() == HARNESS_STAGES.keys()
            and previous["tests"].keys() == ENGINE_AND_CORE_STAGES.keys(), "Selected handoff test groups differ")
    tests = {harness: sorted(set(names + mac["tests"].get(harness, [])))
             for harness, names in previous["tests"].items()}
    compiled = sorted([*tests, "ptlc_crypto_core"])
    require(selected["tests"] == tests and selected["compiled_harnesses"] == compiled,
            "Selected handoff test selection differs")
    require(selected["target_graph"] == mac["dependency_graph"] == previous["target_graph"],
            "Selected handoff dependency graph differs")

    if evidence_revision is not None:
        require(git(engine, "merge-base", engine_revision, evidence_revision).decode("ascii").strip() == engine_revision,
                "Evidence revision does not contain the tested engine revision")
        require(read_blob(engine, engine_revision, f"evidence/{mac_name}") == mac_raw,
                "macOS evidence differs from the tested source revision")

    if evidence_revision is not None and not object_roots:
        expected = workspace_files(engine, core, revisions)
        manifest = source_inventory(expected)
        require(len(manifest) == selected["source_manifest_bytes"]
                and sha256(manifest) == selected["source_manifest_sha256"], "Linux source inventory pin differs")
        require(sha256(expected["Cargo.lock"]) == selected["workspace_lock_sha256"] == mac["workspace_lock_sha256"],
                "Linux follow-up lock differs")
        check_command(selected["command"])
        check_command(selected["boot_assembly_command"])
        return {"application_core": "NO_GO", "independent_review": "NOT_ESTABLISHED",
                "evidence_revision": evidence_revision, "subject_revisions": revisions,
                "source_inventory": "MATCHED", "source_files": len(expected),
                "original_linux_streams": "NOT_SUPPLIED", "reported_linux_tests": sum(map(len, tests.values())),
                **check_handoff_receipt_macos((), engine, engine_revision, mac, scope=scope)}

    media = selected["boot_media"]
    kernel_size = selected["kernel_bytes"]
    require(HEX_SHA256.fullmatch(media["kernel_sha256"]) and type(kernel_size) is int
            and 0 < kernel_size < 16 * 1024 * 1024, "Invalid Linux kernel pin")
    read_stream(object_roots, {"sha256": media["kernel_sha256"], "bytes": kernel_size})
    if scope == "handoff-entry":
        require(selected["earlier_admission"] == {"outcome": "FAILURE", "reason": "SHARED_SCRATCH_QUOTA",
                                                   "guest_started": False}, "Earlier Linux admission differs")
    if scope not in ("selected-handoff", "handoff-candidate"):
        assembly = selected["boot_assembly_command"]
        check_command(assembly)
        require(read_stream(object_roots, assembly["stdout"]) == (media["initramfs_sha256"] + "\n").encode("ascii"),
                "Linux boot assembly output differs")
        read_stream(object_roots, assembly["stderr"])
    older = json.loads(read_evidence("nom-early-handoff-native-linux-arm64.json"))
    result = verify_archived_run(object_roots, engine, core, selected, older, mac["workspace_lock_sha256"],
                                 ENGINE_AND_CORE_STAGES, compiled)
    if receipt_scope:
        result.update(check_handoff_receipt_macos(object_roots, engine, engine_revision, mac, scope=scope))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--object-root", type=Path, action="append")
    inputs.add_argument("--source-only", metavar="EVIDENCE_REVISION",
                        help="Check receipt evidence from an exact Git revision without original streams")
    parser.add_argument("--core", type=Path, required=True)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--zero-amount", action="store_true", help="Verify the zero-amount recovery selection")
    selection.add_argument("--momentum-archive", action="store_true", help="Verify the signed momentum archive run")
    selection.add_argument("--selected-handoff", dest="handoff_scope", action="store_const", const="selected-handoff",
                           help="Verify the selected handoff recovery tests")
    selection.add_argument("--handoff-candidate", dest="handoff_scope", action="store_const", const="handoff-candidate",
                           help="Verify the early handoff candidate tests")
    selection.add_argument("--handoff-entry", dest="handoff_scope", action="store_const", const="handoff-entry",
                           help="Verify the signed entry checks for early handoff candidates")
    selection.add_argument("--short-send-depth", dest="handoff_scope", action="store_const", const="short-send-depth",
                           help="Verify the selected short send successor depth tests")
    selection.add_argument("--capture-short-send-depth", dest="handoff_scope", action="store_const",
                           const="capture-short-send-depth", help="Verify per-view short send depth tests")
    selection.add_argument("--handoff-receipt-link", dest="handoff_scope", action="store_const",
                           const="handoff-receipt-link", help="Verify the receipt linkage native test streams")
    selection.add_argument("--handoff-receipt-policy", dest="handoff_scope", action="store_const",
                           const="handoff-receipt-policy", help="Verify the recorded timing policy native test streams")
    selection.add_argument("--handoff-receipt-replay", dest="handoff_scope", action="store_const",
                           const="handoff-receipt-replay", help="Verify the historical receipt replay native test streams")
    selection.add_argument("--handoff-outcome", dest="handoff_scope", action="store_const",
                           const="handoff-outcome", help="Verify the recorded outcome review native test streams")
    selection.add_argument("--handoff-preflight", dest="handoff_scope", action="store_const",
                           const="handoff-preflight", help="Verify the pre-handoff review native test streams")
    selection.add_argument("--handoff-selection-record", dest="handoff_scope", action="store_const",
                           const="handoff-selection-record", help="Verify offline handoff recording test streams")
    selection.add_argument("--handoff-selection-inspection", dest="handoff_scope", action="store_const",
                           const="handoff-selection-inspection", help="Verify offline handoff inspection test streams")
    selection.add_argument("--recorded-handoff-comparison", dest="handoff_scope", action="store_const",
                           const="recorded-handoff-comparison", help="Verify recorded handoff comparison test streams")
    selection.add_argument("--retained-handoff-outcome", dest="handoff_scope", action="store_const",
                           const="retained-handoff-outcome", help="Verify retained handoff outcome test streams")
    selection.add_argument("--retained-handoff-reconciliation", dest="handoff_scope", action="store_const",
                           const="retained-handoff-reconciliation", help="Verify retained handoff reconciliation test streams")
    args = parser.parse_args()
    if args.source_only is not None and not (args.momentum_archive or args.handoff_scope in RECEIPT_SCOPES):
        parser.error("--source-only requires a momentum archive or handoff receipt selection")
    try:
        if args.zero_amount:
            result = check_zero_amount(args.object_root, ENGINE, args.core)
        elif args.momentum_archive:
            result = check_momentum_archive(args.object_root, ENGINE, args.core, evidence_revision=args.source_only)
        elif args.handoff_scope:
            result = check_selected_handoff(args.object_root, ENGINE, args.core, scope=args.handoff_scope,
                                            evidence_revision=args.source_only)
        else:
            result = check(args.object_root, ENGINE, args.core)
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, subprocess.TimeoutExpired) as error:
        reason = str(error) if type(error) is ValueError else "Verification input unavailable or invalid"
        parser.exit(1, reason + "\n")
    print(json.dumps(result, sort_keys=True))
