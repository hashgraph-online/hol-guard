"""Standalone MCP server configuration adapter."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..path_support import read_text_file_within_root
from .base import iter_safe_recursive_files
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_MAX_MANIFEST_BYTES = 2 * 1024 * 1024
_REGISTRY_SCHEMA = re.compile(
    r"https://static\.modelcontextprotocol\.io/schemas/[0-9]{4}-[0-9]{2}-[0-9]{2}/server\.schema\.json"
)
_REGISTRY_NAME = re.compile(r"[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+")


def _load_manifest(root: Path, path: Path) -> tuple[dict[str, object], bool]:
    try:
        payload = json.loads(read_text_file_within_root(root, path, max_bytes=_MAX_MANIFEST_BYTES))
    except (OSError, UnicodeError, ValueError, RecursionError):
        return {}, False
    return (payload, True) if isinstance(payload, dict) else ({}, True)


def _registry_name(manifest: dict[str, object]) -> str | None:
    name = manifest.get("name")
    return name if isinstance(name, str) and len(name) <= 200 and _REGISTRY_NAME.fullmatch(name) else None


def is_registry_mcp_manifest(manifest: dict[str, object]) -> bool:
    """Recognize the registry document without downloading a schema or asserting conformance."""
    schema = manifest.get("$schema")
    return (isinstance(schema, str) and _REGISTRY_SCHEMA.fullmatch(schema) is not None) or (
        _registry_name(manifest) is not None
        and isinstance(manifest.get("version"), str)
        and (isinstance(manifest.get("remotes"), list) or isinstance(manifest.get("packages"), list))
    )


class MCPAdapter:
    """Detect MCP declarations without requiring a host plugin manifest."""

    ecosystem_id = Ecosystem.MCP

    def detect(self, root: Path) -> list[PackageCandidate]:
        candidates: list[PackageCandidate] = []
        fallback_paths: dict[Path, Path] = {}
        valid_roots: set[Path] = set()
        for manifest_path in iter_safe_recursive_files(root, root, "*"):
            if manifest_path.name not in {".mcp.json", "mcp.json", "server.json"}:
                continue
            manifest, readable = _load_manifest(root, manifest_path)
            if not _looks_like_mcp_manifest(manifest, manifest_path.name):
                # Keep unreadable or oversized MCP-named files in the scan so
                # the security checks can report the failure instead of
                # treating the file as absent.
                if readable:
                    continue
                fallback_paths.setdefault(manifest_path.parent, manifest_path)
                continue
            valid_roots.add(manifest_path.parent)
            candidates.append(
                PackageCandidate(
                    ecosystem=Ecosystem.MCP,
                    package_kind="mcp-server",
                    root_path=manifest_path.parent,
                    manifest_path=manifest_path,
                    detection_reason=f"found standalone MCP declaration {manifest_path.name}",
                )
            )
        for parent, manifest_path in fallback_paths.items():
            if parent not in valid_roots:
                candidates.append(
                    PackageCandidate(
                        ecosystem=Ecosystem.MCP,
                        package_kind="mcp-server",
                        root_path=parent,
                        manifest_path=manifest_path,
                        detection_reason=f"found MCP declaration with unreadable metadata {manifest_path.name}",
                    )
                )
        return candidates

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        path = candidate.manifest_path
        manifest = _load_manifest(candidate.root_path, path)[0] if path else {}
        registry_manifest = path is not None and path.name == "server.json" and is_registry_mcp_manifest(manifest)
        registry_name = _registry_name(manifest) if registry_manifest else None
        version = manifest.get("version") if registry_manifest else None
        servers = manifest.get("mcpServers")
        if not isinstance(servers, dict):
            servers = manifest.get("servers")
        names = (registry_name,) if registry_name else tuple(sorted(servers)) if isinstance(servers, dict) else ()
        return NormalizedPackage(
            ecosystem=Ecosystem.MCP,
            package_kind=candidate.package_kind,
            root_path=candidate.root_path,
            manifest_path=candidate.manifest_path,
            name=registry_name or candidate.root_path.name,
            version=version if isinstance(version, str) and len(version) <= 128 else None,
            components={
                "mcp_servers": names,
                "mcp_files": (candidate.manifest_path.name,) if candidate.manifest_path else (),
            },
            raw_manifest=manifest,
        )


def _looks_like_mcp_manifest(manifest: dict[str, object] | None, filename: str) -> bool:
    if not isinstance(manifest, dict):
        return False
    if isinstance(manifest.get("mcpServers"), dict) or isinstance(manifest.get("servers"), dict):
        return True
    if filename != "server.json":
        return False
    if is_registry_mcp_manifest(manifest):
        return True
    return isinstance(manifest.get("transport"), (str, dict)) and any(
        isinstance(manifest.get(key), str) for key in ("command", "url", "endpoint")
    )
