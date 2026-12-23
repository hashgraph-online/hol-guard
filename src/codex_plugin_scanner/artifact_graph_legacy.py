"""Public-safe package and capability graph construction."""

from __future__ import annotations

import hashlib
import json
import re
from itertools import chain
from pathlib import Path

from .artifact_graph_wire import without_private_endpoints
from .models import PackageSummary, ScanResult

_MAX_NODE_COUNT = 512
_MAX_EDGE_COUNT = 1024
_MAX_TEXT_LENGTH = 180
_PATH_PREFIX = re.compile(r"^(?:[~/\\]|[A-Za-z]:[\\/])")


def _hash(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def _public_text(value: str | None) -> str | None:
    if not value or len(value) > _MAX_TEXT_LENGTH or any(ord(char) < 32 for char in value):
        return None
    if (
        _PATH_PREFIX.match(value)
        or value.startswith("../")
        or value.startswith("..\\")
        or value.startswith("./")
        or value.startswith(".\\")
        or "/private/" in value
        or "\\private\\" in value
    ):
        return None
    return value


def public_capabilities(capabilities: tuple[str, ...], *, snapshot: bool = False) -> list[str]:
    """Exclude local paths and ambiguous legacy prompt labels before publication."""
    public = set()
    for capability in without_private_endpoints(capabilities):
        if _public_text(capability) is None:
            continue
        kind, _, operand = capability.partition(":")
        if kind.casefold() in {"file_paths", "prompt", "prompts"}:
            continue
        if kind == "component":
            _, _, operand = operand.partition(":")
            # Snapshot digests include repo-relative component files. The graph omits paths.
            if snapshot and "/" in operand and _package_relative_component(operand):
                public.add(capability)
                continue
            if "/" in operand or "\\" in operand:
                continue
        if operand.startswith("<user>") or (operand and _public_text(operand) is None):
            continue
        public.add(capability)
    return sorted(public)


def _package_relative_component(value: str) -> bool:
    if value == "./":
        return True
    if not re.fullmatch(r"[A-Za-z0-9._/-]+", value):
        return False
    if re.search(r"(?:gh[pous]_|sk-)[\w-]{8,}|\b(?:gh[pous]_|sk-)", value, re.I):
        return False
    parts = value.removeprefix("./").removesuffix("/").split("/")
    return all(part.lower() not in {"", ".", "..", "private"} for part in parts)


def _package_id(package: PackageSummary, scan_root: Path) -> str | None:
    path = Path(package.manifest_path or package.root_path)
    try:
        relative = path.relative_to(scan_root)
    except ValueError:
        return None
    if ".." in relative.parts:
        return None
    identity = [package.ecosystem, package.package_kind, relative.as_posix()]
    if package.ecosystem == "claude" and package.package_kind == "single-plugin" and path.name == "marketplace.json":
        # Several local packages can take their manifest from the same marketplace file.
        package_root = Path(package.root_path)
        if not package_root.is_relative_to(scan_root):
            return None
        root_relative = package_root.relative_to(scan_root)
        if ".." in root_relative.parts:
            return None
        identity.extend([root_relative.as_posix(), package.name or ""])
    elif package.marketplace_manifest_path is not None:
        marketplace = Path(package.marketplace_manifest_path)
        if not marketplace.is_relative_to(scan_root):
            return None
        marketplace_relative = marketplace.relative_to(scan_root)
        if ".." in marketplace_relative.parts:
            return None
        identity.extend([marketplace_relative.as_posix(), package.marketplace_entry_name or ""])
    return "package-" + _hash(identity)


def build_artifact_graph(result: ScanResult) -> dict[str, object]:
    """Associate detected packages with component kinds, capabilities, and dependency declarations."""
    root = Path(result.plugin_dir)
    packages: dict[str, PackageSummary] = {}
    truncated = False
    child_packages = (package for child in result.plugin_results for package in child.packages)
    for package in chain(result.packages, child_packages):
        truncated |= package.dependencies_incomplete
        package_id = _package_id(package, root)
        if package_id is None:
            truncated = True
        else:
            packages.setdefault(package_id, package)

    nodes: dict[str, dict[str, object]] = {"root": {"id": "root", "kind": "artifact", "artifactKind": result.scope}}
    edges: list[dict[str, str]] = []

    def add(parent: str, edge_type: str, node_id: str, *, scope: str | None = None, **fields: str) -> bool:
        nonlocal truncated
        if len(edges) >= _MAX_EDGE_COUNT or (node_id not in nodes and len(nodes) >= _MAX_NODE_COUNT):
            truncated = True
            return False
        nodes.setdefault(node_id, {"id": node_id, **fields})
        edge = {"from": parent, "to": node_id, "type": edge_type}
        if scope is not None:
            edge["scope"] = scope
        edges.append(edge)
        return True

    for package_id, package in sorted(packages.items()):
        if not add(
            "root",
            "contains",
            package_id,
            kind="package",
            ecosystem=package.ecosystem,
            packageKind=package.package_kind,
        ):
            break
        package_node = nodes[package_id]
        if name := _public_text(package.name):
            package_node["name"] = name
        if entry_name := _public_text(package.marketplace_entry_name):
            package_node["marketplaceEntryName"] = entry_name
        if version := _public_text(package.version):
            package_node["version"] = version
        if package.components:
            package_node["components"] = sorted(set(package.components))
        if capabilities := public_capabilities(package.declared_capabilities):
            package_node["declaredCapabilities"] = capabilities

    for package_id, package in sorted(packages.items()):
        if package_id not in nodes:
            break
        for component in sorted(set(package.components)):
            surface_id = "surface-" + _hash([package_id, component])
            if not add(package_id, "exposes", surface_id, kind="surface", surfaceType=component):
                break
        for capability in public_capabilities(package.declared_capabilities):
            capability_id = "capability-" + _hash(capability)
            if not add(package_id, "declares", capability_id, kind="capability", value=capability):
                break

    for package_id, package in sorted(packages.items()):
        if package_id not in nodes:
            break
        for index, dependency in enumerate(package.dependencies):
            dependency_id = "dependency-" + _hash([package_id, index])
            for scope in dependency.scopes:
                if not add(
                    package_id,
                    "declaresDependency",
                    dependency_id,
                    scope=scope,
                    kind="dependency",
                    dependencyEcosystem=dependency.ecosystem,
                ):
                    break

    return {
        "schemaVersion": "artifact-graph.v1",
        "nodes": list(nodes.values()),
        "edges": edges,
        "truncated": truncated,
    }
