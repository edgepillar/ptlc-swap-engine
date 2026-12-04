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
from pathlib import Path

from verify_cross_chain_review import HEX_SHA256, git, read_blob, read_file, require, safe_relative, sha256
from verify_nom_early_handoff import GIT_ID, check_command, read_stream
from verify_nom_native_linux import verify_guest


ENGINE = Path(__file__).resolve().parent.parent
MAX_UNPACKED_OVERLAY = 8 * 1024 * 1024
MANIFESTS = {
    "Cargo.lock": "Cargo.workspace.lock",
    "Cargo.toml": "Cargo.workspace.toml",
    "ptlc-crypto-core/Cargo.toml": "ptlc-crypto-core.Cargo.toml",
}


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


def verify_source_overlay(compressed, expected, init_sha256):
    files = unpack_overlay(compressed)
    manifest = b"".join(f"{sha256(raw)}  {name}\n".encode("ascii") for name, raw in sorted(expected.items()))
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
    media = selected["boot_media"]
    require(media["base_capsule_sha256"] == older["boot_media"]["read_only_capsule_sha256"]
            and media["kernel_sha256"] == older["guest_kernel_sha256"], "Linux follow-up boot inputs differ")
    size = media["initramfs_bytes"] - older["boot_media"]["initramfs_bytes"]
    require(size > 0, "Linux source overlay size differs")
    compressed = read_stream(object_roots, {"sha256": media["source_overlay_sha256"], "bytes": size})
    verify_boot_capsule(object_roots, media["base_capsule_sha256"], older["boot_media"]["initramfs_bytes"],
                        compressed, media["initramfs_sha256"])
    expected = workspace_files(engine, core, revisions)
    require(sha256(expected["Cargo.lock"]) == selected["workspace_lock_sha256"]
            == reinclusion["workspace_lock_sha256"], "Linux follow-up lock differs")
    manifest = verify_source_overlay(compressed, expected, media["guest_init_sha256"])
    require(read_stream(object_roots, {"sha256": sha256(manifest), "bytes": len(manifest)}) == manifest,
            "Linux follow-up retained manifest differs")

    command = selected["command"]
    check_command(command)
    read_stream(object_roots, command["stderr"])
    output = read_stream(object_roots, command["stdout"]).decode("utf-8").replace("\r", "")
    require(re.findall(r"^PTLC_NATIVE_SOURCE ([0-9a-f]{64})$", output, re.M) == [sha256(manifest)],
            "Linux follow-up guest source check differs")
    verify_guest(output, selected)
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--object-root", type=Path, action="append", required=True)
    parser.add_argument("--core", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(check(args.object_root, ENGINE, args.core), sort_keys=True))
