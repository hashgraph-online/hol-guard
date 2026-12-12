"""Claude Code ecosystem adapter."""

from __future__ import annotations

from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import TypeGuard

from ..path_support import resolves_within_root
from ._json_support import load_json_object
from .base import IGNORED_ECOSYSTEM_DIRS, iter_safe_recursive_files
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_load_json = load_json_object
_PATH_COMPONENTS = {
    "commands": ("commands", "*.md"),
    "agents": ("agents", "*.md"),
    "outputStyles": ("output-styles", "*.md"),
    "themes": ("themes", "*.json"),
}
_MARKETPLACE_COMPONENTS = (*_PATH_COMPONENTS, "skills", "hooks")
_DISPLAY_FIELDS = ("displayName", "description", "author", "homepage", "repository", "license", "keywords")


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
            if own_manifest.is_symlink() or (own_manifest.exists() and not own_manifest.is_file()):
                continue
            entry_manifest_path = own_manifest if own_manifest.is_file() else manifest_path
        except OSError:
            continue
        candidates.append(
            PackageCandidate(
                ecosystem=Ecosystem.CLAUDE,
                package_kind="single-plugin",
                root_path=plugin_root,
                manifest_path=entry_manifest_path,
                detection_reason="local plugin declared in .claude-plugin/marketplace.json",
                manifest_entry=entry,
                manifest_entry_index=entry_index,
                marketplace_manifest_path=manifest_path,
            )
        )
    return candidates


def _component_values(field: str, raw: object) -> list[object]:
    if field == "commands" and isinstance(raw, dict):
        return [item.get("source") for item in raw.values() if isinstance(item, dict)]
    return raw if isinstance(raw, list) else [raw]


def _instruction_paths(root: Path, field: str, *declarations: object) -> tuple[str, ...]:
    paths: set[Path] = set()
    seen: set[Path] = set()
    values = (value for raw in declarations for value in _component_values(field, raw))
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
        elif path.is_dir() and field in {"commands", "outputStyles", "themes"}:
            paths.update(iter_safe_recursive_files(root, path, _PATH_COMPONENTS[field][1]))
        elif field != "skills" and path.is_file() and path.match(_PATH_COMPONENTS[field][1]):
            paths.add(path)
    return tuple(sorted(path.relative_to(root).as_posix() for path in paths))


def _declared_json_files(root: Path, field: str, raw: object) -> tuple[Path, ...]:
    return tuple(
        dict.fromkeys(
            path
            for value in _component_values(field, raw)
            if isinstance(value, str) and value.startswith("./")
            if (path := _local_path(root, value)) is not None and path.is_file() and path.suffix == ".json"
        )
    )


def is_hook_event_map(declaration: object) -> TypeGuard[dict[str, list[object]]]:
    return isinstance(declaration, dict) and all(
        isinstance(event, str) and isinstance(matchers, list) for event, matchers in declaration.items()
    )


def _append_hook_events(events: dict[str, list[object]], declaration: object) -> None:
    if is_hook_event_map(declaration):
        for event, matchers in declaration.items():
            events.setdefault(event, []).extend(matchers)


def _effective_hooks(
    root: Path, manifest_hooks: object, entry_hooks: object
) -> tuple[dict[str, list[object]], tuple[str, ...]]:
    default_events: dict[str, list[object]] = {}
    default_file = _local_path(root, "hooks/hooks.json")
    files = [default_file] if default_file is not None and default_file.is_file() else []
    if files:
        _append_hook_events(default_events, _load_json(files[0], root=root).get("hooks"))
    declared_events: dict[str, list[object]] = {}
    for value in _component_values("hooks", manifest_hooks):
        if isinstance(value, dict):
            _append_hook_events(declared_events, value)
        elif isinstance(value, str):
            for path in _declared_json_files(root, "hooks", value):
                if path not in files:
                    files.append(path)
                    _append_hook_events(declared_events, _load_json(path, root=root).get("hooks"))
    entry_events: dict[str, list[object]] = {}
    _append_hook_events(entry_events, entry_hooks)
    _append_hook_events(default_events, {**declared_events, **entry_events})
    return default_events, tuple(path.relative_to(root).as_posix() for path in files)


class ClaudeAdapter:
    """Adapter for Claude Code plugins and marketplaces."""

    ecosystem_id = Ecosystem.CLAUDE

    def detect(self, root: Path) -> list[PackageCandidate]:
        standalone: list[PackageCandidate] = []
        for manifest_path in iter_safe_recursive_files(root, root, "plugin.json"):
            if manifest_path.parent.name != ".claude-plugin":
                continue
            standalone.append(
                PackageCandidate(
                    ecosystem=Ecosystem.CLAUDE,
                    package_kind="single-plugin",
                    root_path=manifest_path.parent.parent,
                    manifest_path=manifest_path,
                    detection_reason="found .claude-plugin/plugin.json",
                )
            )
        marketplaces: list[PackageCandidate] = []
        for manifest_path in iter_safe_recursive_files(root, root, "marketplace.json"):
            if manifest_path.parent.name != ".claude-plugin":
                continue
            marketplaces.append(
                PackageCandidate(
                    ecosystem=Ecosystem.CLAUDE,
                    package_kind="marketplace",
                    root_path=manifest_path.parent.parent,
                    manifest_path=manifest_path,
                    detection_reason="found .claude-plugin/marketplace.json",
                )
            )
            marketplaces.extend(_marketplace_plugins(manifest_path))
        listed_manifests = {item.manifest_path for item in marketplaces if item.manifest_entry is not None}
        return [item for item in standalone if item.manifest_path not in listed_manifests] + marketplaces

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        entry = candidate.manifest_entry or {}
        marketplace_path = candidate.marketplace_manifest_path
        if marketplace_path is None and candidate.manifest_entry is not None:
            marketplace_path = candidate.manifest_path
        has_overlay = bool(entry) and marketplace_path is not None and candidate.manifest_path != marketplace_path
        if entry and not has_overlay:
            manifest = dict(entry)
        else:
            manifest = _load_json(candidate.manifest_path) if candidate.manifest_path else {}
        strict_mode = entry.get("strict", True)
        declared = {field: entry[field] for field in _MARKETPLACE_COMPONENTS if field in entry}
        overlay = declared if has_overlay and strict_mode is True else {}
        conflicts = tuple(declared) if has_overlay and strict_mode is False else ()
        if has_overlay:
            manifest.update({key: entry[key] for key in _DISPLAY_FIELDS if key in entry})
            if "defaultEnabled" in entry:
                manifest["defaultEnabled"] = entry["defaultEnabled"]
            if "version" in entry:
                manifest.setdefault("version", entry["version"])

        root = candidate.root_path
        raw_name = manifest.get("name")
        raw_version = manifest.get("version")
        metadata = {
            key: value
            for key in ("description", "homepage", "repository", "license")
            if isinstance((value := manifest.get(key)), str)
        }
        if candidate.package_kind == "marketplace":
            return NormalizedPackage(
                ecosystem=Ecosystem.CLAUDE,
                package_kind=candidate.package_kind,
                root_path=root,
                manifest_path=candidate.manifest_path,
                name=raw_name if isinstance(raw_name, str) else None,
                version=raw_version if isinstance(raw_version, str) else None,
                metadata=metadata,
                raw_manifest=manifest,
            )
        components: dict[str, tuple[str, ...]] = {}
        experimental = manifest.get("experimental")
        if isinstance(experimental, dict) and "themes" in experimental:
            manifest["themes"] = experimental["themes"]
        for field, (directory, pattern) in _PATH_COMPONENTS.items():
            key = "output_styles" if field == "outputStyles" else field
            if field in manifest or field in overlay:
                components[key] = _instruction_paths(root, field, manifest.get(field), overlay.get(field))
            elif (root / directory).is_dir():
                components[key] = tuple(
                    path.relative_to(root).as_posix()
                    for path in iter_safe_recursive_files(root, root / directory, pattern)
                )

        skills_dir = root / "skills"
        entry_skills_replace_default = (
            marketplace_path is not None
            and root == marketplace_path.parent.parent
            and ("skills" in overlay or (not has_overlay and "skills" in entry))
        )
        if skills_dir.is_dir() and not entry_skills_replace_default:
            components["skills"] = tuple(
                path.relative_to(root).as_posix() for path in iter_safe_recursive_files(root, skills_dir, "SKILL.md")
            )
        elif candidate.package_kind == "single-plugin" and "skills" not in manifest and "skills" not in overlay:
            root_skill = _local_path(root, "SKILL.md")
            if root_skill is not None and root_skill.is_file():
                components["skills"] = ("SKILL.md",)
        declared_skills = _instruction_paths(root, "skills", manifest.get("skills"), overlay.get("skills"))
        if declared_skills:
            components["skills"] = tuple(sorted(set(components.get("skills", ())).union(declared_skills)))

        raw_entry_hooks = entry.get("hooks")
        marketplace_hooks_invalid = "hooks" in entry and not is_hook_event_map(raw_entry_hooks)
        base_hooks = None if entry and not has_overlay else manifest.get("hooks")
        entry_hooks = overlay.get("hooks") if has_overlay else entry.get("hooks")
        if marketplace_hooks_invalid:
            entry_hooks = None
        hooks, hook_files = _effective_hooks(root, base_hooks, entry_hooks)
        if hooks or "hooks" in manifest:
            manifest["hooks"] = hooks
        if hook_files:
            components["hooks"] = hook_files
        for field, key, default_name in (
            ("mcpServers", "mcp_servers", ".mcp.json"),
            ("lspServers", "lsp_servers", ".lsp.json"),
        ):
            default_file = _local_path(root, default_name)
            paths = list(_declared_json_files(root, field, manifest.get(field)))
            if default_file is not None and default_file.is_file():
                paths.insert(0, default_file)
            if paths:
                components[key] = tuple(dict.fromkeys(path.relative_to(root).as_posix() for path in paths))

        inline_components = tuple(
            kind
            for kind, field in (
                ("hooks", "hooks"),
                ("mcp_servers", "mcpServers"),
                ("lsp_servers", "lspServers"),
                ("user_config", "userConfig"),
                ("channels", "channels"),
            )
            if manifest.get(field)
        )
        overlay_claims = {field: value for field, value in overlay.items() if field != "hooks"}

        policies: dict[str, str] = {}
        if candidate.package_kind != "marketplace":
            policy = entry.get("strict") if entry else manifest.get("strict")
            if isinstance(policy, bool):
                policies["strict"] = "true" if policy else "false"
        entry_name = entry.get("name")

        return NormalizedPackage(
            ecosystem=Ecosystem.CLAUDE,
            package_kind=candidate.package_kind,
            root_path=root,
            manifest_path=candidate.manifest_path,
            name=raw_name if isinstance(raw_name, str) else None,
            version=raw_version if isinstance(raw_version, str) else None,
            metadata=metadata,
            components=components,
            policies=policies,
            raw_manifest=manifest,
            component_manifests=(overlay_claims,) if overlay_claims else (),
            manifest_entry_index=candidate.manifest_entry_index,
            marketplace_manifest_path=marketplace_path,
            marketplace_entry_name=entry_name if isinstance(entry_name, str) else None,
            marketplace_conflicting_components=conflicts,
            marketplace_hooks_invalid=marketplace_hooks_invalid,
            inline_components=inline_components,
        )
