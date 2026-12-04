#!/usr/bin/env python3
"""Verify the retained native Linux ARM64 run for the v2 NoM selection."""

import argparse
import json
import re
from pathlib import Path

from cargo_graph import fingerprint, normalized_graph
from verify_cross_chain_review import read_file, require, sha256
from verify_nom_early_handoff import (
    SUBJECT_V2, check_command, check_compiled_harnesses, check_selected_harness, read_stream,
)


HARNESS_STAGES = {
    "ptlc_swap_engine": "TESTS_LIBRARY",
    "ptlc-review": "TESTS_REVIEW",
    "review_cli": "TESTS_CLI",
}
GUEST_STAGES = [
    "KERNEL", "TOOLS", "WORKSPACE_LOCK", "METADATA_BEGIN", "METADATA_END",
    "LINK_BEGIN", "LINK_OK", "PROC_MACRO_LINK_OK", "BUILD_BEGIN", "BUILD_END",
    *HARNESS_STAGES.values(),
]


def stage(output, name):
    parts = output.split(f"\nPTLC_NATIVE_{name}\n")
    require(len(parts) == 2, f"Missing or repeated Linux stage {name}")
    return parts[1].split("\nPTLC_NATIVE_", 1)[0]


def verify_guest(output, receipt, harness_stages=HARNESS_STAGES, compiled_harnesses=None):
    endings = re.findall(r"^PTLC_NATIVE_DONE (\d+)$", output, re.M)
    require(endings == ["0"], "Linux guest exit differs")
    expected_stages = GUEST_STAGES[:-len(HARNESS_STAGES)] + list(harness_stages.values())
    require(re.findall(r"^PTLC_NATIVE_([A-Z_]+)$", output, re.M) == expected_stages,
            "Linux guest stage order differs")
    media = re.findall(r"^PTLC_NATIVE_MEDIA (.+)$", output, re.M)
    require(len(media) == 1 and json.loads(media[0]) == receipt["boot_media"], "Linux boot media differs")
    require(receipt["boot_media"]["accelerator"] == "tcg"
            and receipt["boot_media"]["cpu"] == "cortex-a72", "Linux guest CPU configuration differs")
    kernel = stage(output, "KERNEL")
    require(kernel.splitlines()[0] == receipt["guest"], "Linux guest kernel differs")
    require(re.findall(r"^\s*(\w+):", kernel, re.M) == ["lo"], "Linux guest interfaces differ")
    tools = stage(output, "TOOLS").splitlines()
    rust_version = receipt["rust_version"]
    require(tools[0].startswith(f"rustc {rust_version} ")
            and f"host: {receipt['compiler_host']}" in tools
            and any(line.startswith(f"cargo {rust_version} ") for line in tools),
            "Native Linux toolchain differs")
    lock = stage(output, "WORKSPACE_LOCK").split()
    require(lock == [receipt["workspace_lock_sha256"], "Cargo.lock"], "Guest lock digest differs")
    metadata = json.loads(stage(output, "METADATA_BEGIN"))
    require(fingerprint(normalized_graph(metadata)) == receipt["target_graph"],
            "Native Linux dependency graph differs")
    built = stage(output, "BUILD_BEGIN")
    check_compiled_harnesses("\n".join(line for line in built.splitlines() if line.startswith("{")),
                             compiled_harnesses if compiled_harnesses is not None else receipt["tests"])
    require(harness_stages.keys() == receipt["tests"].keys(), "Linux test harness scope differs")
    for name, marker in harness_stages.items():
        result = re.findall(r"^running \d+ tests?\n.*?^test result: [^\n]+$", stage(output, marker), re.M | re.S)
        require(len(result) == 1, f"Incomplete or repeated Linux harness {name}")
        check_selected_harness(result[0].encode("ascii"), receipt["tests"][name])


def check(object_roots):
    repo = SUBJECT_V2.parent.parent
    subject = json.loads(read_file(SUBJECT_V2))
    cross_blob = read_file(repo / "evidence/nom-early-handoff-linux-arm64.json")
    cross = json.loads(cross_blob)
    selected = json.loads(read_file(repo / "evidence/nom-early-handoff-native-linux-arm64.json"))
    require(selected["schema"] == "ptlc-nom-early-handoff-native-linux-arm64-v1"
            and selected["application_core"] == "NO_GO"
            and selected["independent_review"] == "NOT_ESTABLISHED", "Linux report boundary differs")
    require(sha256(cross_blob) == selected["cross_execution_record_sha256"], "Cross-execution record differs")
    require(selected["subject_revisions"] == {"ptlc-swap-engine": subject["engine_revision"],
                                              "ptlc-crypto-core": subject["core_revision"]}
            and subject["engine_revision"] == cross["engine_revision"]
            and subject["core_revision"] == cross["core_revision"], "Linux source pins differ")
    require(selected["compiler_host"] == cross["target"] == "aarch64-unknown-linux-musl"
            and selected["guest"] == cross["guest"] and selected["target_graph"] == cross["target_graph"],
            "Linux build target or dependency graph differs")
    require(selected["guest_iso_sha256"] == cross["iso_sha256"]
            and selected["guest_kernel_sha256"] == cross["kernel_sha256"]
            and selected["guest_initramfs_sha256"] == cross["initramfs_base_sha256"], "Linux base media differs")
    require(selected["workspace_lock_sha256"] == cross["workspace_lock_sha256"]
            == subject["workspace_files_sha256"]["qualification/Cargo.workspace.lock"], "Linux lock pins differ")
    init = read_file(SUBJECT_V2.with_name("nom-arm64-linux-guest-init.sh"))
    require(sha256(init) == selected["guest_init_sha256"], "Linux guest init digest differs")
    require(selected["tests"].keys() == cross["tests"].keys() == HARNESS_STAGES.keys()
            and all(sorted(selected["tests"][name]) == sorted(cross["tests"][name]) for name in HARNESS_STAGES),
            "Linux test selection differs")
    check_command(selected["command"])
    verify_guest(read_stream(object_roots, selected["command"]["stdout"]).decode("utf-8").replace("\r", ""),
                 selected)
    read_stream(object_roots, selected["command"]["stderr"])
    failures = (
        ("unpack", 1), ("loader", 127), ("storage", 101), ("macro_link", 101),
        ("compiler_crash", 101), ("proc_macro_execution", 139), ("dynamic_crt", 139),
        ("zig_driver", 1), ("zig_lld", 1),
    )
    for label, guest_exit in failures:
        original = selected[f"prior_guest_{label}_failure"]
        check_command(original)
        prior = read_stream(object_roots, original["stdout"])
        require(re.findall(rb"^PTLC_NATIVE_DONE (\d+)\r?$", prior, re.M) == [str(guest_exit).encode("ascii")]
                and original["guest_exit"] == guest_exit, "Prior Linux guest result differs")
        read_stream(object_roots, original["stderr"])
    for label in ("wrapper", "hvf_launch"):
        original = selected[f"prior_{label}_failure"]
        check_command(original, expected_exit=1)
        for stream in ("stdout", "stderr"):
            read_stream(object_roots, original[stream])
    timeout = selected["prior_guest_timeout"]
    check_command(timeout, expected_exit=1)
    prior_stdout = read_stream(object_roots, timeout["stdout"])
    prior_stderr = read_stream(object_roots, timeout["stderr"])
    require(timeout["guest_exit"] is None and b"PTLC_NATIVE_DONE" not in prior_stdout
            and b"subprocess.TimeoutExpired" in prior_stderr, "Prior Linux timeout differs")
    return {"application_core": "NO_GO", "independent_review": "NOT_ESTABLISHED",
            "original_linux_streams": "MATCHED", "tests": sum(map(len, selected["tests"].values()))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--object-root", action="append", required=True, type=Path)
    print(json.dumps(check(parser.parse_args().object_root), sort_keys=True))
