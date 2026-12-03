"""Summarize the resolved package graph without Cargo checkout paths."""

import hashlib
import json
import sys


def normalized_graph(metadata):
    packages = {
        package["id"]: [package["name"], package["version"], package["source"]]
        for package in metadata["packages"]
    }
    identities = {tuple(package) for package in packages.values()}
    if len(identities) != len(packages) or len(packages) != len(metadata["packages"]):
        raise ValueError("Package identities are ambiguous")

    resolution = metadata["resolve"]
    nodes = {}
    for node in resolution["nodes"]:
        if node["id"] in nodes:
            raise ValueError("Duplicate resolution node")
        dependencies = [
            {
                "alias": dependency["name"],
                "package": packages[dependency["pkg"]],
                "kinds": sorted(
                    dependency["dep_kinds"],
                    key=canonical_json,
                ),
            }
            for dependency in node["deps"]
        ]
        nodes[node["id"]] = {
            "package": packages[node["id"]],
            "features": sorted(node["features"]),
            "dependencies": sorted(dependencies, key=canonical_json),
        }
    if nodes.keys() != packages.keys():
        raise ValueError("Resolution does not cover all packages")

    return {
        "workspace_members": sorted(
            (packages[member] for member in metadata["workspace_members"]),
            key=canonical_json,
        ),
        "workspace_default_members": sorted(
            (packages[member] for member in metadata["workspace_default_members"]),
            key=canonical_json,
        ),
        "root": packages[resolution["root"]] if resolution["root"] is not None else None,
        "nodes": sorted(nodes.values(), key=canonical_json),
    }


def canonical_json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def fingerprint(graph):
    return {
        "package_count": len(graph["nodes"]),
        "dependency_count": sum(len(node["dependencies"]) for node in graph["nodes"]),
        "normalized_graph_sha256": hashlib.sha256(
            canonical_json(graph).encode("ascii")
        ).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(fingerprint(normalized_graph(json.load(sys.stdin))), sort_keys=True))
