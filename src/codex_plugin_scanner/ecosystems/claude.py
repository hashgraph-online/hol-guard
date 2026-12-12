"""Claude Code ecosystem adapter."""

from __future__ import annotations

from pathlib import Path, PurePosixPath, PureWindowsPath

from ..path_support import resolves_within_root
from ._json_support import load_json_object
from .base import IGNORED_ECOSYSTEM_DIRS, iter_safe_recursive_files
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_load_json = load_json_object


def _local_path(root: Path, value: str) -> Path | None:
    if "\\" in value or "\0" in value:
        return None
    relative = PurePosixPath(value)
    if relative.is_absolute() or ".." in relative.parts:
        return None
    path = root
    try:
        for part in relative.parts:
            if part in IGNORED_ECOSYSTEM_DIRS or PureWindowsPath(part).drive:
                return None
            path /= part
            if path.is_symlink():
                return None
        return path if resolves_within_root(root, path, require_exists=True) else None
    except OSError:
        return None


def _marketplace_plugin_root(root: Path, source: object, plugin_base: Path | None) -> Path | None:
    if not isinstance(source, str) or not source:
        return None
    if source == "." or source.startswith("./"):
        return _local_path(root, source)
    if plugin_base is not None and "/" not in source:
        return _local_path(plugin_base, source)
    return None


def _marketplace_plugins(manifest_path: Path) -> list[PackageCandidate]:
    root = manifest_path.parent.parent
    manifest = _load_json(manifest_path)
    entries = manifest.get("plugins")
    if not isinstance(entries, list):
        return []
    metadata = manifest.get("metadata")
    base = metadata.get("pluginRoot") if isinstance(metadata, dict) else None
    plugin_base = _local_path(root, base) if isinstance(base, str) and base else None

    candidates: list[PackageCandidate] = []
    for entry_index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not isinstance(name := entry.get("name"), str) or not name.strip():
            continue
        plugin_root = _marketplace_plugin_root(root, entry.get("source"), plugin_base)
        if plugin_root is None:
            continue
        config_dir = plugin_root / ".claude-plugin"
        own_manifest = config_dir / "plugin.json"
        try:
            if not plugin_root.is_dir() or config_dir.is_symlink():
                continue
            if own_manifest.is_symlink() or own_manifest.exists():
                continue
        except OSError:
            continue
        candidates.append(
            PackageCandidate(
                ecosystem=Ecosystem.CLAUDE,
                package_kind="single-plugin",
                root_path=plugin_root,
                manifest_path=manifest_path,
                detection_reason="local plugin declared in .claude-plugin/marketplace.json",
                manifest_entry=entry,
                manifest_entry_index=entry_index,
            )
        )
    return candidates


def _instruction_paths(root: Path, field: str, raw: object) -> tuple[str, ...]:
    if field == "commands" and isinstance(raw, dict):
        values = [item.get("source") for item in raw.values() if isinstance(item, dict)]
    else:
        values = raw if isinstance(raw, list) else [raw]
    paths: set[Path] = set()
    seen: set[Path] = set()
    for value in values:
        if not isinstance(value, str) or not (value.startswith("./") or (field == "skills" and value == ".")):
            continue
        path = _local_path(root, value)
        if path is None or path in seen:
            continue
        seen.add(path)
        if path.is_dir() and field == "skills":
            skill = _local_path(path, "SKILL.md")
            if skill is not None and skill.is_file():
                paths.add(skill)
                continue
            paths.update(
                item for item in iter_safe_recursive_files(root, path, "SKILL.md") if item.parent.parent == path
            )
        elif path.is_dir() and field == "commands":
            paths.update(iter_safe_recursive_files(root, path, "*.md"))
        elif field != "skills" and path.is_file() and path.suffix == ".md":
            paths.add(path)
    return tuple(sorted(str(path.relative_to(root)) for path in paths))


class ClaudeAdapter:
    """Adapter for Claude Code plugins and marketplaces."""

    ecosystem_id = Ecosystem.CLAUDE

    def detect(self, root: Path) -> list[PackageCandidate]:
        candidates: list[PackageCandidate] = []
        for manifest_path in iter_safe_recursive_files(root, root, "plugin.json"):
            if manifest_path.parent.name != ".claude-plugin":
                continue
            candidates.append(
                PackageCandidate(
                    ecosystem=Ecosystem.CLAUDE,
                    package_kind="single-plugin",
                    root_path=manifest_path.parent.parent,
                    manifest_path=manifest_path,
                    detection_reason="found .claude-plugin/plugin.json",
                )
            )
        for manifest_path in iter_safe_recursive_files(root, root, "marketplace.json"):
            if manifest_path.parent.name != ".claude-plugin":
                continue
            candidates.append(
                PackageCandidate(
                    ecosystem=Ecosystem.CLAUDE,
                    package_kind="marketplace",
                    root_path=manifest_path.parent.parent,
                    manifest_path=manifest_path,
                    detection_reason="found .claude-plugin/marketplace.json",
                )
            )
            candidates.extend(_marketplace_plugins(manifest_path))
        return candidates

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        manifest = candidate.manifest_entry
        if manifest is None:
            manifest = _load_json(candidate.manifest_path) if candidate.manifest_path else {}
        root = candidate.root_path
        components = self._plugin_components(candidate, manifest) if candidate.package_kind == "single-plugin" else {}

        policies: dict[str, str] = {}
        if candidate.package_kind != "marketplace":
            strict_mode = manifest.get("strict")
            if isinstance(strict_mode, bool):
                policies["strict"] = "true" if strict_mode else "false"
        raw_name = manifest.get("name")
        raw_version = manifest.get("version")

        return NormalizedPackage(
            ecosystem=Ecosystem.CLAUDE,
            package_kind=candidate.package_kind,
            root_path=root,
            manifest_path=candidate.manifest_path,
            name=raw_name if isinstance(raw_name, str) else None,
            version=raw_version if isinstance(raw_version, str) else None,
            metadata={
                key: value
                for key in ("description", "homepage", "repository", "license")
                if isinstance((value := manifest.get(key)), str)
            },
            components=components,
            policies=policies,
            raw_manifest=manifest,
            manifest_entry_index=candidate.manifest_entry_index,
        )

    @staticmethod
    def _plugin_components(candidate: PackageCandidate, manifest: dict[str, object]) -> dict[str, tuple[str, ...]]:
        root = candidate.root_path
        components: dict[str, tuple[str, ...]] = {}
        commands_dir = root / "commands"
        agents_dir = root / "agents"
        skills_dir = root / "skills"
        hooks_file = _local_path(root, "hooks/hooks.json")
        mcp_file = _local_path(root, ".mcp.json")
        marketplace_entry_at_root = (
            candidate.manifest_entry is not None
            and candidate.manifest_path is not None
            and root == candidate.manifest_path.parent.parent
        )
        if "commands" not in manifest and commands_dir.is_dir():
            components["commands"] = tuple(
                str(path.relative_to(root)) for path in iter_safe_recursive_files(root, commands_dir, "*.md")
            )
        if "agents" not in manifest and agents_dir.is_dir():
            components["agents"] = tuple(
                str(path.relative_to(root)) for path in iter_safe_recursive_files(root, agents_dir, "*.md")
            )
        if skills_dir.is_dir() and not (marketplace_entry_at_root and "skills" in manifest):
            components["skills"] = tuple(
                str(path.relative_to(root)) for path in iter_safe_recursive_files(root, skills_dir, "SKILL.md")
            )
        elif "skills" not in manifest:
            root_skill = _local_path(root, "SKILL.md")
            if root_skill is not None and root_skill.is_file():
                components["skills"] = ("SKILL.md",)
        for field in ("commands", "agents", "skills"):
            declared = _instruction_paths(root, field, manifest.get(field))
            if declared:
                defaults = components.get(field, ())
                components[field] = tuple(sorted(set((*defaults, *declared))))
        if hooks_file is not None and hooks_file.is_file():
            components["hooks"] = (str(hooks_file.relative_to(root)),)
        if mcp_file is not None and mcp_file.is_file():
            components["mcp_servers"] = (str(mcp_file.relative_to(root)),)

        return components
