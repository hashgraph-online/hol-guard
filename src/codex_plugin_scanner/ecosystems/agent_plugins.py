"""Discover portable Agent Plugins by their declared manifest format."""

from __future__ import annotations

import json
import re
from contextlib import suppress
from itertools import islice
from pathlib import Path

from ..capabilities import CAPABILITY_MANIFEST_KEYS
from ..path_support import read_text_file_within_root, resolves_within_root
from ..skill_frontmatter import read_skill_metadata, resolve_skill_files
from .base import iter_safe_recursive_files
from .mcp import read_mcp_manifest
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_SCHEMA = re.compile(r"https://agent-plugins\.org/schemas/[0-9]+\.[0-9]+\.[0-9]+/plugin\.schema\.json")
_HOST_MANIFEST_DIRECTORIES = frozenset({".codex-plugin", ".claude-plugin", ".cursor-plugin", ".kimi-plugin"})
_MAX_PORTABLE_SKILLS = 1_000


def _read_manifest(path: Path) -> dict[str, object]:
    try:
        manifest = json.loads(read_text_file_within_root(path.parent, path))
    except (OSError, ValueError, RuntimeError):
        return {}
    return manifest if isinstance(manifest, dict) else {}


def portable_skill_files(root: Path) -> tuple[tuple[Path, ...], bool]:
    """Identify the bounded set of fixed-location skill components and unsafe siblings."""
    skills_dir = root / "skills"
    files, unsafe_entries = resolve_skill_files(root, skills_dir)
    portable_files = (path for path in files if path.parent.parent == skills_dir and not path.is_symlink())
    return tuple(islice(portable_files, _MAX_PORTABLE_SKILLS)), unsafe_entries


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
        component_manifests: list[dict[str, object]] = []
        for component in ("skills", "assets"):
            path = root / component
            if resolves_within_root(root, path) and path.is_dir():
                components[component] = (component,)
        mcp = root / "mcp.json"
        if resolves_within_root(root, mcp) and mcp.is_file():
            components["mcp_files"] = ("mcp.json",)
            component_manifests.append(read_mcp_manifest(root, mcp)[0])
        if "skills" in components:
            skills, _ = portable_skill_files(root)
            for skill in skills:
                with suppress(OSError, ValueError, RuntimeError):
                    frontmatter = read_skill_metadata(root, skill) or {}
                    component_manifests.append(
                        {key: frontmatter[key] for key in CAPABILITY_MANIFEST_KEYS if key in frontmatter}
                    )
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
            component_manifests=tuple(component_manifests),
        )
