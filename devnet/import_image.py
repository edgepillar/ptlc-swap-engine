#!/usr/bin/env python3
"""Import a local RC3 candidate image from pinned, locally retained inputs."""

import argparse
import gzip
import hashlib
import io
import json
import os
import stat
import struct
import subprocess
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

from runner import Docker, IMAGE, REVISION, SHA256, TREE, Refused, require


SOURCE = (2804495, "31a5d17e077e984a3fc81be63ffbef49e9b71d51618453a90fbb8fafe3ccafda")
BOOT = (403152031, "335e6e2b1aa004ef2e9335fafec60fd6b42e4147f33c14895fcbc447609e9a90")
ROOTFS = {
    "usr/bin/busybox": (919304, "dd10691d81c84f0182f5af5f1583d566ddc0b9d0d9fc46b41b99b83c398306dd"),
    "usr/lib/ld-musl-aarch64.so.1": (723480, "652a04bcb0326733f762eca799887bbc9e070df0a0d6668238769f6dfcdc77c2"),
}
STOCK = f"go-zenon-{REVISION}/docker/devnet/"


def open_pinned(path, size, digest):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    try:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size == size, "Pinned input size differs")
        actual = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            actual.update(block)
        require(actual.hexdigest() == digest, "Pinned input digest differs")
        stream.seek(0)
        return stream
    except BaseException:
        stream.close()
        raise


def byte_field(stream, size):
    data = stream.read(size)
    require(len(data) == size, "Truncated boot capsule entry")
    return data


def rootfs(boot):
    selected = {}
    with open_pinned(boot, *BOOT) as original, gzip.GzipFile(fileobj=original) as stream:
        offset = 0
        while selected.keys() != ROOTFS.keys():
            header = byte_field(stream, 110)
            require(header[:6] == b"070701", "Unsupported boot capsule entry")
            size = int(header[54:62], 16)
            length = int(header[94:102], 16)
            require(0 < length <= 4096 and offset + size < 2**31, "Boot capsule entry exceeds its bound")
            name = byte_field(stream, length).rstrip(b"\0").decode("ascii")
            offset += 110 + length
            offset += len(byte_field(stream, (-offset) % 4))
            require(name != "TRAILER!!!", "Selected runtime file is missing")
            if name in ROOTFS:
                expected, digest = ROOTFS[name]
                require(name not in selected and size == expected and int(header[14:22], 16) == 0o100755,
                        "Runtime file identity differs")
                body = byte_field(stream, size)
                require(hashlib.sha256(body).hexdigest() == digest, "Runtime file digest differs")
                selected[name] = body
            else:
                remaining = size
                while remaining:
                    remaining -= len(byte_field(stream, min(1024 * 1024, remaining)))
            offset += size
            offset += len(byte_field(stream, (-offset) % 4))
    return selected


def stock_assets(source):
    result = {}
    total = 0
    with open_pinned(source, *SOURCE) as original, zipfile.ZipFile(original) as archive:
        for member in archive.infolist():
            if member.is_dir() or not member.filename.startswith(STOCK):
                continue
            name = member.filename[len(STOCK):]
            relative = PurePosixPath(name)
            mode = stat.S_IFMT(member.external_attr >> 16)
            total += member.file_size
            require(name == relative.as_posix() and not relative.is_absolute() and ".." not in relative.parts
                    and name not in result and mode in (0, stat.S_IFREG) and total <= 4 * 1024 * 1024,
                    "Unsupported stock devnet asset")
            result[name] = archive.read(member)
    require({"entrypoint.sh", "genesis.json"}.issubset(result), "Stock devnet inputs are incomplete")
    return result


def check_node_elf(stream, size):
    header = byte_field(stream, 64)
    require(header[:6] == b"\x7fELF\x02\x01" and int.from_bytes(header[18:20], "little") == 183,
            "Node is not a Linux ARM64 ELF")
    table = struct.unpack_from("<Q", header, 32)[0]
    entry, count = struct.unpack_from("<HH", header, 54)
    require(entry == 56 and 0 < count <= 128 and 64 <= table <= size - entry * count,
            "ELF program headers differ")
    stream.seek(table)
    headers = byte_field(stream, entry * count)
    require(all(struct.unpack_from("<I", headers, i * entry)[0] != 3 for i in range(count)),
            "The node must use static linking")
    stream.seek(0)


def layer(source, boot, binary, metadata):
    require(metadata["schema"] == "ptlc-rc3-linux-cgo-node-candidate-v1" and metadata["source_revision"] == REVISION
            and metadata["source_tree"] == TREE and metadata["source_archive_sha256"] == SOURCE[1]
            and metadata["target"] == "linux-arm64" and metadata["cgo_enabled"] is True
            and 0 < metadata["binary_bytes"] <= 100 * 1024 * 1024, "Node build scope differs")
    runtime = rootfs(boot)
    assets = stock_assets(source)
    require(hashlib.sha256(assets["genesis.json"]).hexdigest() == metadata["stock_genesis_sha256"],
            "Stock genesis bytes differ")
    payload = io.BytesIO()
    with open_pinned(binary, metadata["binary_bytes"], metadata["binary_sha256"]) as node, tarfile.open(fileobj=payload, mode="w") as tar:
        check_node_elf(node, metadata["binary_bytes"])

        def file(name, size, mode, contents):
            entry = tarfile.TarInfo(name)
            entry.size = size
            entry.mode = mode
            tar.addfile(entry, contents)

        def link(name, target):
            entry = tarfile.TarInfo(name)
            entry.type = tarfile.SYMTYPE
            entry.linkname = target
            tar.addfile(entry)

        file("usr/local/bin/znnd", metadata["binary_bytes"], 0o755, node)
        busybox = runtime["usr/bin/busybox"]
        loader = runtime["usr/lib/ld-musl-aarch64.so.1"]
        file("usr/bin/busybox", len(busybox), 0o755, io.BytesIO(busybox))
        file("lib/ld-musl-aarch64.so.1", len(loader), 0o755, io.BytesIO(loader))
        link("lib/libc.musl-aarch64.so.1", "ld-musl-aarch64.so.1")
        for applet in ("sh", "cp", "mkdir", "chmod", "wget"):
            link(f"bin/{applet}", "/usr/bin/busybox")
        for name, body in sorted(assets.items()):
            if name == "entrypoint.sh":
                file("entrypoint.sh", len(body), 0o755, io.BytesIO(body))
            else:
                file(f"devnet/{name}", len(body), 0o600, io.BytesIO(body))
    return payload.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--boot-capsule", type=Path, required=True)
    parser.add_argument("--node", type=Path, required=True)
    parser.add_argument("--node-record", type=Path, required=True)
    args = parser.parse_args()
    try:
        with args.node_record.open("rb") as stream:
            raw = stream.read(64 * 1024 + 1)
        require(len(raw) <= 64 * 1024, "Build record exceeds its bound")
        metadata = json.loads(raw)
        docker = Docker("ptlc-rc3-import", args.socket)
        require(not docker.call("image", "ls", "--filter", f"reference={IMAGE}", "--quiet").strip(),
                "The selected image tag already exists")
        payload = layer(args.source, args.boot_capsule, args.node, metadata)
        changes = (
            "ENV HOME=/root PATH=/usr/local/bin:/usr/bin:/bin",
            'ENTRYPOINT ["/entrypoint.sh"]',
            f"LABEL org.opencontainers.image.revision={REVISION}",
            f"LABEL org.zenon.source-tree={TREE}",
        )
        image = docker.call("image", "import", "--platform", "linux/arm64",
                            *(item for change in changes for item in ("--change", change)),
                            "-", IMAGE, payload=payload, timeout=120).decode("ascii").strip()
        require(image.startswith("sha256:") and SHA256.fullmatch(image[7:]), "Imported image ID differs")
        docker.verify_image(image)
        report = {"image_id": image, "source_revision": REVISION, "source_tree": TREE,
                  "node_sha256": metadata["binary_sha256"], "stock_genesis_sha256": metadata["stock_genesis_sha256"],
                  "minimal_runtime_capsule_sha256": BOOT[1], "runtime": "NOT_RUN"}
    except (Refused, OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        parser.exit(1, (str(error) if isinstance(error, Refused) else "Image input or import unavailable") + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
