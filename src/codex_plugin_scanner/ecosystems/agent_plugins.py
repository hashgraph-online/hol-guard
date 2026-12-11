"""Discover portable Agent Plugins by their declared manifest format."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..path_support import read_text_file_within_root, resolves_within_root
from .base import iter_safe_recursive_files
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_SCHEMA = re.compile(r"https://agent-plugins\.org/schemas/[0-9]+\.[0-9]+\.[0-9]+/plugin\.schema\.json")
_HOST_MANIFEST_DIRECTORIES = frozenset({".codex-plugin", ".claude-plugin", ".kimi-plugin"})


def _read_manifest(path: Path) -> dict[str, object]:
    try:
        manifest = json.loads(read_text_file_within_root(path.parent, path))
    except (OSError, ValueError, RuntimeError):
        return {}
    return manifest if isinstance(manifest, dict) else {}


class AgentPluginsAdapter:
    """Recognize a specification declaration, independently of conformance."""

    ecosystem_id = Ecosystem.AGENT_PLUGINS

    def detect(self, root: Path) -> list[PackageCandidate]:
        candidates: list[PackageCandidate] = []
        for manifest_path in iter_safe_recursive_files(root, root, "plugin.json"):
            if manifest_path.parent.name in _HOST_MANIFEST_DIRECTORIES:
                continue
            schema = _read_manifest(manifest_path).get("$schema")
            if isinstance(schema, str) and _SCHEMA.fullmatch(schema):
                candidates.append(
                    PackageCandidate(
                        ecosystem=self.ecosystem_id,
                        package_kind="single-plugin",
                        root_path=manifest_path.parent,
                        manifest_path=manifest_path,
                        detection_reason="found Agent Plugins schema declaration in plugin.json",
                    )
                )
        return candidates

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        root = candidate.root_path
        manifest_path = candidate.manifest_path or root / "plugin.json"
        manifest = _read_manifest(manifest_path)
        components: dict[str, tuple[str, ...]] = {}
        for component in ("skills", "assets"):
            path = root / component
            if resolves_within_root(root, path) and path.is_dir():
                components[component] = (component,)
        mcp = root / "mcp.json"
        if resolves_within_root(root, mcp) and mcp.is_file():
            components["mcp_files"] = ("mcp.json",)
        name = manifest.get("name")
        version = manifest.get("version")
        return NormalizedPackage(
            ecosystem=self.ecosystem_id,
            package_kind=candidate.package_kind,
            root_path=root,
            manifest_path=manifest_path,
            name=name if isinstance(name, str) else None,
            version=version if isinstance(version, str) else None,
            components=components,
            raw_manifest=manifest,
        )
