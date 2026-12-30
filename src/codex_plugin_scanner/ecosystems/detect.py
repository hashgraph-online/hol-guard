"""Ecosystem auto-detection across adapters."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from ..checks.manifest import KEBAB_RE, SEMVER_RE
from ..checks.manifest_support import safe_manifest_path
from ._json_support import load_json_object
from .agent_plugins import portable_skill_files
from .mcp import is_registry_mcp_manifest, read_mcp_manifest
from .registry import get_default_adapters
from .types import Ecosystem, PackageCandidate

_WRAPPER_REQUIRED_FIELDS = frozenset({"name", "version", "description"})
_WRAPPER_FIELDS = _WRAPPER_REQUIRED_FIELDS | {"skills"}


def _covered_by_portable_package(
    candidate: PackageCandidate, portable_roots: set[Path], covered_skills: set[Path]
) -> bool:
    if candidate.ecosystem is Ecosystem.MCP:
        return (
            candidate.manifest_path is not None
            and candidate.manifest_path.name == "mcp.json"
            and candidate.root_path.resolve() in portable_roots
        )
    if candidate.ecosystem is Ecosystem.SKILL:
        return candidate.manifest_path is not None and candidate.manifest_path.resolve() in covered_skills
    return False


def _covered_by_host_package(candidate: PackageCandidate, host_roots: tuple[Path, ...]) -> bool:
    root = candidate.root_path.resolve()
    if not any(root == host_root or host_root in root.parents for host_root in host_roots):
        return False
    manifest_path = candidate.manifest_path
    if candidate.ecosystem is Ecosystem.MCP and manifest_path is not None and manifest_path.name == "server.json":
        manifest, _ = read_mcp_manifest(candidate.root_path, manifest_path)
        return not is_registry_mcp_manifest(manifest)
    return True


def codex_wrapper_kind(root: Path, manifest: dict[str, object]) -> Literal["authored", "compatible", "invalid"]:
    """Classify a minimal compatibility shape, not the manifest's provenance."""
    if not manifest or not manifest.keys() <= _WRAPPER_FIELDS:
        return "authored"

    # A safe custom directory is an authored declaration and keeps its full
    # Codex scan. Invalid paths need the existing Codex manifest/skills checks.
    skills = manifest.get("skills")
    if isinstance(skills, str) and skills not in ("./skills", "./skills/") and safe_manifest_path(root, skills):
        return "authored"

    if not manifest.keys() >= _WRAPPER_REQUIRED_FIELDS:
        return "invalid"
    name, version, description = (manifest[field] for field in ("name", "version", "description"))
    if (
        not isinstance(name, str)
        or KEBAB_RE.match(name) is None
        or not isinstance(version, str)
        or SEMVER_RE.match(version) is None
        or not isinstance(description, str)
        or not description
    ):
        return "invalid"
    if "skills" not in manifest:
        return "compatible"

    # The emitter's default is ./skills/; existing wrappers also use ./skills.
    if not isinstance(skills, str) or skills not in ("./skills", "./skills/"):
        return "invalid"
    directory = root / "skills"
    if not directory.is_symlink() and safe_manifest_path(root, skills, require_exists=True) and directory.is_dir():
        return "compatible"
    return "invalid"


def _is_compatible_codex_wrapper(candidate: PackageCandidate) -> bool:
    if candidate.manifest_path is None:
        return False
    manifest = load_json_object(candidate.manifest_path, root=candidate.root_path)
    return codex_wrapper_kind(candidate.root_path, manifest) == "compatible"


def _dedupe_candidates(candidates: list[PackageCandidate]) -> list[PackageCandidate]:
    unique: dict[tuple[str, str, str, str], PackageCandidate] = {}
    claude_marketplace_plugin_roots = {
        candidate.root_path.resolve()
        for candidate in candidates
        if candidate.ecosystem is Ecosystem.CLAUDE and candidate.manifest_entry is not None
    }
    priority = {
        "single-plugin": 0,
        "extension": 0,
        "workspace-bundle": 1,
        "marketplace": 2,
    }
    for candidate in candidates:
        root = candidate.root_path.resolve()
        use_manifest_key = (
            candidate.ecosystem is Ecosystem.MCP
            or (candidate.ecosystem is Ecosystem.CURSOR and candidate.package_kind == "marketplace")
            or (
                candidate.ecosystem is Ecosystem.CLAUDE
                and (
                    candidate.manifest_entry is not None
                    or (candidate.package_kind == "marketplace" and root in claude_marketplace_plugin_roots)
                )
            )
        )
        entry_name = str(candidate.manifest_entry["name"]) if candidate.manifest_entry is not None else ""
        manifest_key = candidate.marketplace_manifest_path or candidate.manifest_path
        location = root
        if use_manifest_key and manifest_key is not None:
            location = manifest_key
            if candidate.ecosystem is not Ecosystem.CURSOR:
                location = location.resolve()
        key = (
            candidate.ecosystem.value,
            str(location),
            entry_name,
            str(root) if candidate.manifest_entry is not None else "",
        )
        existing = unique.get(key)
        if existing is None:
            unique[key] = candidate
            continue
        existing_priority = priority.get(existing.package_kind, 99)
        next_priority = priority.get(candidate.package_kind, 99)
        if next_priority < existing_priority:
            unique[key] = candidate
    values = list(unique.values())
    opencode_package_roots = {
        candidate.root_path.resolve()
        for candidate in values
        if candidate.ecosystem is Ecosystem.OPENCODE
        and candidate.manifest_path is not None
        and candidate.manifest_path.name == "package.json"
    }
    values = [
        candidate
        for candidate in values
        if not (
            candidate.ecosystem is Ecosystem.CODEX
            and candidate.package_kind == "single-plugin"
            and candidate.root_path.resolve() in opencode_package_roots
            and _is_compatible_codex_wrapper(candidate)
        )
    ]
    host_roots = tuple(
        candidate.root_path.resolve()
        for candidate in values
        if candidate.ecosystem not in {Ecosystem.AGENT_PLUGINS, Ecosystem.CURSOR, Ecosystem.MCP, Ecosystem.SKILL}
        and not (candidate.ecosystem is Ecosystem.CLAUDE and candidate.package_kind == "marketplace")
    )
    portable_roots = {
        candidate.root_path.resolve() for candidate in values if candidate.ecosystem is Ecosystem.AGENT_PLUGINS
    }
    covered_portable_skills: set[Path] = set()
    for portable_root in portable_roots:
        skills, unsafe_entries = portable_skill_files(portable_root)
        if not unsafe_entries:
            covered_portable_skills.update(skill.resolve() for skill in skills)
    values = [
        candidate
        for candidate in values
        if candidate.ecosystem not in {Ecosystem.MCP, Ecosystem.SKILL}
        or (
            not _covered_by_portable_package(candidate, portable_roots, covered_portable_skills)
            and not _covered_by_host_package(candidate, host_roots)
        )
    ]
    return sorted(
        values,
        key=lambda candidate: (candidate.ecosystem.value, str(candidate.root_path), candidate.package_kind),
    )


def detect_packages(root: Path, ecosystem: Ecosystem | None = None) -> list[PackageCandidate]:
    """Detect package candidates under a repository root."""

    detected: list[PackageCandidate] = []
    for adapter in get_default_adapters():
        if ecosystem is not None and adapter.ecosystem_id != ecosystem:
            continue
        detected.extend(adapter.detect(root))
    return _dedupe_candidates(detected)
