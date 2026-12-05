"""Standalone MCP server configuration adapter."""

from __future__ import annotations

from pathlib import Path

from ._json_support import load_json_object
from .base import iter_safe_recursive_files
from .types import Ecosystem, NormalizedPackage, PackageCandidate


class MCPAdapter:
    """Detect MCP declarations without requiring a host plugin manifest."""

    ecosystem_id = Ecosystem.MCP

    def detect(self, root: Path) -> list[PackageCandidate]:
        candidates: list[PackageCandidate] = []
        for manifest_path in iter_safe_recursive_files(root, root, "*"):
            if manifest_path.name not in {".mcp.json", "mcp.json", "server.json"}:
                continue
            manifest = load_json_object(manifest_path)
            if not _looks_like_mcp_manifest(manifest, manifest_path.name):
                continue
            candidates.append(
                PackageCandidate(
                    ecosystem=Ecosystem.MCP,
                    package_kind="mcp-server",
                    root_path=manifest_path.parent,
                    manifest_path=manifest_path,
                    detection_reason=f"found standalone MCP declaration {manifest_path.name}",
                )
            )
        return candidates

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        manifest = load_json_object(candidate.manifest_path) if candidate.manifest_path else {}
        servers = manifest.get("mcpServers") if isinstance(manifest, dict) else None
        if not isinstance(servers, dict):
            servers = manifest.get("servers") if isinstance(manifest, dict) else None
        names = tuple(sorted(str(name) for name in servers)) if isinstance(servers, dict) else ()
        return NormalizedPackage(
            ecosystem=Ecosystem.MCP,
            package_kind=candidate.package_kind,
            root_path=candidate.root_path,
            manifest_path=candidate.manifest_path,
            name=candidate.root_path.name,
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
    return isinstance(manifest.get("transport"), (str, dict)) and any(
        isinstance(manifest.get(key), str) for key in ("command", "url", "endpoint")
    )
