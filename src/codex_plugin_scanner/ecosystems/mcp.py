"""Standalone MCP server configuration adapter."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..path_support import read_text_file_within_root
from .native_projection import detect_adapter, parse_adapter
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_MAX_MANIFEST_BYTES = 2 * 1024 * 1024
_SOURCE_ENTRIES = {"server.py", "main.py", "src/server.py", "src/main.py"}
_REGISTRY_SCHEMA = re.compile(
    r"https://static\.modelcontextprotocol\.io/schemas/[0-9]{4}-[0-9]{2}-[0-9]{2}/server\.schema\.json"
)
_REGISTRY_NAME = re.compile(r"[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+")


def read_mcp_manifest(root: Path, path: Path) -> tuple[dict[str, object], bool]:
    """Read an MCP declaration with the shared configuration size limit."""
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
        return detect_adapter(root, self.ecosystem_id)

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        return parse_adapter(candidate)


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
