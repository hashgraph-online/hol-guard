"""Discover portable Agent Plugins by their declared manifest format."""

from __future__ import annotations

import json
import re
from contextlib import suppress
from itertools import islice
from pathlib import Path

from ..capabilities import CAPABILITY_MANIFEST_KEYS
from ..path_support import is_safe_relative_path, path_entry_exists, read_text_file_within_root, resolves_within_root
from ..skill_frontmatter import read_skill_metadata, resolve_skill_files
from ._json_support import load_json_object
from .base import iter_safe_recursive_files
from .claude import is_hook_event_map
from .mcp import read_mcp_manifest
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_SCHEMA = re.compile(r"https://agent-plugins\.org/schemas/[0-9]+\.[0-9]+\.[0-9]+/plugin\.schema\.json")
_HOST_MANIFEST_DIRECTORIES = frozenset({".codex-plugin", ".claude-plugin", ".cursor-plugin", ".kimi-plugin"})
_MAX_PORTABLE_SKILLS = 1_000
_MAX_OPENAI_HOOK_SOURCES = 64


def _read_manifest(root: Path, path: Path) -> dict[str, object] | None:
    try:
        manifest = json.loads(read_text_file_within_root(root, path))
    except (OSError, ValueError, RuntimeError):
        return None
    return manifest if isinstance(manifest, dict) else None


def portable_skill_files(root: Path) -> tuple[tuple[Path, ...], bool]:
    """Identify the bounded set of fixed-location skill components and unsafe siblings."""
    skills_dir = root / "skills"
    files, unsafe_entries = resolve_skill_files(root, skills_dir, portable=True)
    portable_files = (path for path in files if path.parent.parent == skills_dir and not path.is_symlink())
    return tuple(islice(portable_files, _MAX_PORTABLE_SKILLS)), unsafe_entries


def _openai_settings(root: Path, manifest: dict[str, object]) -> tuple[dict[str, object], bool, str | None]:
    extensions = manifest.get("extensions")
    inline = extensions.get("com.openai") if isinstance(extensions, dict) else None
    if isinstance(inline, dict):
        return inline, False, "plugin.json"
    overlay = root / ".codex-plugin" / "plugin.json"
    if not path_entry_exists(overlay):
        return {}, False, None
    settings = _read_manifest(root, overlay)
    return settings or {}, settings is None, overlay.relative_to(root).as_posix()


def _openai_resource_path(root: Path, source: object) -> Path | None:
    if (
        isinstance(source, str)
        and "\\" not in source
        and "\x00" not in source
        and ".." not in Path(source).parts
        and is_safe_relative_path(root, source, require_prefix=True)
    ):
        return root / source
    return None


def _valid_app_mapping(root: Path, path: Path) -> bool:
    apps = load_json_object(path, root=root).get("apps")
    return isinstance(apps, dict) and all(
        isinstance(app, dict)
        and isinstance(app.get("id"), str)
        and (app.get("category") is None or isinstance(app.get("category"), str))
        for app in apps.values()
    )


def _valid_onboarding_skill(root: Path, path: Path) -> bool:
    if path.name != "SKILL.md":
        return False
    try:
        metadata = read_skill_metadata(root, path)
    except (OSError, ValueError, RuntimeError):
        return False
    return metadata is not None and all(
        isinstance(value, str) and value.strip() for value in (metadata.get("name"), metadata.get("description"))
    )


def _openai_hook_components(
    root: Path, settings: dict[str, object]
) -> tuple[tuple[str, ...], tuple[dict[str, object], ...], int]:
    if "hooks" not in settings and not path_entry_exists(root / "hooks" / "hooks.json"):
        return (), (), 0
    declaration = settings.get("hooks", "./hooks/hooks.json")
    sources = declaration if isinstance(declaration, list) else [declaration]
    bounded_sources = sources[:_MAX_OPENAI_HOOK_SOURCES]
    if any(isinstance(source, str) for source in bounded_sources) and any(
        isinstance(source, dict) for source in bounded_sources
    ):
        return (), (), len(sources)
    files: dict[Path, str] = {}
    hook_manifests: list[dict[str, object]] = []
    unchecked = len(sources) - len(bounded_sources)
    for source in bounded_sources:
        if isinstance(source, dict):
            events = source.get("hooks")
            if is_hook_event_map(events):
                hook_manifests.append({"hooks": events})
                continue
            if source.keys() <= {"description"} and (
                source.get("description") is None or isinstance(source.get("description"), str)
            ):
                continue
        path = _openai_resource_path(root, source)
        if path is not None:
            if path in files:
                continue
            payload = load_json_object(path, root=root)
            events = payload.get("hooks")
            if is_hook_event_map(events):
                files[path] = path.relative_to(root).as_posix()
                hook_manifests.append({"hooks": events})
                continue
        unchecked += 1
    return tuple(files.values()), tuple(hook_manifests), unchecked


class AgentPluginsAdapter:
    """Recognize a specification declaration, independently of conformance."""

    ecosystem_id = Ecosystem.AGENT_PLUGINS

    def detect(self, root: Path) -> list[PackageCandidate]:
        candidates: list[PackageCandidate] = []
        for manifest_path in iter_safe_recursive_files(root, root, "plugin.json"):
            if manifest_path.parent.name in _HOST_MANIFEST_DIRECTORIES:
                continue
            manifest = _read_manifest(manifest_path.parent, manifest_path)
            schema = manifest.get("$schema") if manifest is not None else None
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
        manifest = _read_manifest(root, manifest_path) or {}
        components: dict[str, tuple[str, ...]] = {}
        component_manifests: list[dict[str, object]] = []
        settings, unchecked_overlay, settings_source = _openai_settings(root, manifest)
        hook_files, hook_manifests, unchecked_hooks = (
            ((), (), 0) if unchecked_overlay else _openai_hook_components(root, settings)
        )
        if hook_files:
            components["hooks"] = hook_files
        component_manifests.extend(hook_manifests)
        unchecked_settings = ["compatibility manifest"] if unchecked_overlay else []
        for field, component, validate in (
            ("apps", "openai_app_mapping", _valid_app_mapping),
            ("onboardingSkill", "openai_onboarding_skill", _valid_onboarding_skill),
        ):
            if field not in settings:
                continue
            path = _openai_resource_path(root, settings[field])
            if path is None or not validate(root, path):
                unchecked_settings.append(field)
            else:
                components[component] = (path.relative_to(root).as_posix(),)
        if unchecked_hooks and not unchecked_settings and "hooks" not in settings:
            settings_source = "hooks/hooks.json"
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
            openai_hook_sources_unchecked=unchecked_hooks,
            openai_settings_unchecked=tuple(unchecked_settings),
            openai_settings_source=settings_source,
        )
