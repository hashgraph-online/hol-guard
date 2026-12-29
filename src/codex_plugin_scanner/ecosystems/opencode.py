"""OpenCode ecosystem adapter."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..json_comment_stripping import strip_jsonc_comments
from ..path_support import path_entry_exists, read_text_file_within_root, resolves_within_root
from .base import iter_safe_recursive_dirs, iter_safe_recursive_files
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_OPENCODE_PACKAGE_DEPENDENCIES = ("@opencode/plugin", "@opencode-ai/plugin")
_DEPENDENCY_FIELDS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")


def _strip_jsonc(text: str) -> str:
    return strip_jsonc_comments(text)


def _parse_opencode_config_text(text: str) -> tuple[dict[str, object] | None, str | None]:
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError):
        return None, "invalid-json"
    if isinstance(payload, dict):
        return payload, None
    return None, "not-object"


def _load_json_or_jsonc(path: Path) -> tuple[dict[str, object], bool, str | None]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}, True, "file-not-found"
    except PermissionError:
        return {}, True, "permission-denied"
    except (OSError, UnicodeDecodeError):
        return {}, True, "read-error"
    return _load_json_or_jsonc_text(path, text)


def _load_json_or_jsonc_text(path: Path, text: str) -> tuple[dict[str, object], bool, str | None]:
    """Parse one captured config generation without reading its path again."""

    has_comments = "//" in text or "/*" in text
    if path.suffix == ".jsonc" and has_comments:
        text = _strip_jsonc(text)
    parsed, parse_reason = _parse_opencode_config_text(text)
    if parsed is not None:
        return parsed, False, None
    if path.suffix != ".jsonc" and has_comments:
        stripped = _strip_jsonc(text)
        if stripped != text:
            parsed, parse_reason = _parse_opencode_config_text(stripped)
            if parsed is not None:
                return parsed, False, None
    return {}, True, parse_reason or "invalid-json"


def _merge_config(base: dict[str, object], layer: dict[str, object]) -> dict[str, object]:
    merged = dict(base)
    for key, value in layer.items():
        previous = merged.get(key)
        if isinstance(previous, dict) and isinstance(value, dict):
            merged[key] = _merge_config(previous, value)
        elif key in {"plugin", "plugins"} and isinstance(previous, list) and isinstance(value, list):
            merged[key] = [*previous, *value]
        else:
            merged[key] = value
    return merged


def _load_json_object(root: Path, path: Path) -> dict[str, object] | None:
    try:
        payload = json.loads(read_text_file_within_root(root, path))
    except (ValueError, OSError, UnicodeError, RecursionError):
        return None
    return payload if isinstance(payload, dict) else None


def _declares_opencode_plugin(manifest: dict[str, object]) -> bool:
    for field_name in _DEPENDENCY_FIELDS:
        dependencies = manifest.get(field_name)
        if isinstance(dependencies, dict) and any(name in dependencies for name in _OPENCODE_PACKAGE_DEPENDENCIES):
            return True
    return False


def _has_gui_plugin_manifest(root: Path, package_path: Path) -> bool:
    package_root = package_path.parent
    if package_root.name == ".opencode" and package_root != root:
        package_root = package_root.parent
    manifest = package_root / "gui" / "plugin.toml"
    return (
        path_entry_exists(manifest)
        and not manifest.is_symlink()
        and manifest.is_file()
        and resolves_within_root(root, manifest, require_exists=True)
    )


def _is_opencode_package(root: Path, package_path: Path, manifest: dict[str, object]) -> bool:
    return _declares_opencode_plugin(manifest) or _has_gui_plugin_manifest(root, package_path)


def _metadata_value(manifest: dict[str, object], key: str) -> str | None:
    value = manifest.get(key)
    if isinstance(value, dict):
        if key == "repository":
            value = value.get("url")
        elif key == "license":
            value = value.get("type")
        else:
            value = None
    return value if isinstance(value, str) else None


def _package_manifest_for_root(root: Path, package_root: Path) -> Path | None:
    for package_path in (package_root / "package.json", package_root / ".opencode" / "package.json"):
        manifest = _load_json_object(root, package_path)
        if manifest is None:
            if (
                path_entry_exists(package_path)
                and not package_path.is_symlink()
                and package_path.is_file()
                and _has_gui_plugin_manifest(root, package_path)
            ):
                return package_path
            continue
        if _is_opencode_package(root, package_path, manifest):
            return package_path
    return None


@dataclass(frozen=True, slots=True)
class OpenCodeCandidate(PackageCandidate):
    config_layers: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class OpenCodePackage(NormalizedPackage):
    config_errors: tuple[tuple[Path, str], ...] = ()
    plugin_sources: dict[str, dict[int | str, Path]] = field(default_factory=dict)
    mcp_source: Path | None = None
    config_path: Path | None = None
    package_manifest_error: str | None = None


def _plugin_sources(
    previous: object,
    current: object,
    sources: dict[int | str, Path],
    path: Path,
) -> dict[int | str, Path]:
    if isinstance(current, list):
        offset = len(previous) if isinstance(previous, list) else 0
        return {**(sources if offset else {}), **{i + offset: path for i in range(len(current))}}
    if isinstance(current, dict):
        return {**(sources if isinstance(previous, dict) else {}), **dict.fromkeys(current, path)}
    return {}


class OpenCodeAdapter:
    """Adapter for OpenCode plugin repositories."""

    ecosystem_id = Ecosystem.OPENCODE

    def detect(self, root: Path) -> list[PackageCandidate]:
        candidates: list[PackageCandidate] = []
        configs: dict[Path, list[Path]] = {}
        for config_name in ("opencode.json", "opencode.jsonc"):
            for manifest_path in iter_safe_recursive_files(root, root, config_name):
                package_root = (
                    manifest_path.parent.parent
                    if manifest_path.parent.name == ".opencode" and manifest_path.parent != root
                    else manifest_path.parent
                )
                configs.setdefault(package_root, []).append(manifest_path)

        for package_root, paths in configs.items():
            layers = tuple(sorted(paths, key=lambda path: (path.parent != package_root, path.name)))
            package_manifest = _package_manifest_for_root(root, package_root)
            candidates.append(
                OpenCodeCandidate(
                    ecosystem=Ecosystem.OPENCODE,
                    package_kind="workspace-bundle",
                    root_path=package_root,
                    manifest_path=package_manifest or layers[-1],
                    detection_reason=f"found {layers[-1].name}",
                    config_layers=layers,
                )
            )

        package_roots = set(configs)
        for opencode_dir in iter_safe_recursive_dirs(root, root, ".opencode"):
            package_root = opencode_dir.parent
            if package_root in package_roots:
                continue
            package_roots.add(package_root)
            candidates.append(
                PackageCandidate(
                    ecosystem=Ecosystem.OPENCODE,
                    package_kind="workspace-bundle",
                    root_path=package_root,
                    manifest_path=_package_manifest_for_root(root, package_root),
                    detection_reason="found .opencode workspace directory",
                )
            )

        for package_path in iter_safe_recursive_files(root, root, "package.json"):
            package_root = package_path.parent
            if package_root.name == ".opencode" and package_root != root:
                package_root = package_root.parent
            if package_root in package_roots:
                continue
            manifest = _load_json_object(root, package_path)
            if manifest is None:
                if not _has_gui_plugin_manifest(root, package_path):
                    continue
            elif not _is_opencode_package(root, package_path, manifest):
                continue
            package_roots.add(package_root)
            candidates.append(
                PackageCandidate(
                    ecosystem=Ecosystem.OPENCODE,
                    package_kind="workspace-bundle",
                    root_path=package_root,
                    manifest_path=package_path,
                    detection_reason="found OpenCode plugin package.json",
                )
            )
        return candidates

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        root = candidate.root_path
        manifest_path = candidate.manifest_path
        config_layers = candidate.config_layers if isinstance(candidate, OpenCodeCandidate) else ()
        if not config_layers and manifest_path is not None and manifest_path.name != "package.json":
            config_layers = (manifest_path,)
        manifest: dict[str, object] = {}
        config_errors: list[tuple[Path, str]] = []
        plugin_sources: dict[str, dict[int | str, Path]] = {}
        mcp_source = None
        for path in config_layers:
            layer, failed, reason = _load_json_or_jsonc(path)
            if failed:
                config_errors.append((path, reason or "invalid-json"))
                continue
            try:
                merged = _merge_config(manifest, layer)
            except RecursionError:
                config_errors.append((path, "invalid-json"))
                continue
            for key in ("plugin", "plugins"):
                if key in layer:
                    plugin_sources[key] = _plugin_sources(
                        manifest.get(key),
                        layer[key],
                        plugin_sources.get(key, {}),
                        path,
                    )
            if "mcp" in layer:
                mcp_source = path
            manifest = merged
        package_path = (
            manifest_path
            if manifest_path is not None and manifest_path.name == "package.json"
            else _package_manifest_for_root(root, root)
        )
        package_manifest: dict[str, object] = {}
        package_manifest_error: str | None = None
        if package_path is not None:
            loaded = _load_json_object(root, package_path)
            if loaded is None:
                if manifest_path == package_path or _has_gui_plugin_manifest(root, package_path):
                    package_manifest_error = "invalid-json"
            else:
                package_manifest = loaded
        if package_manifest and package_path is not None and _is_opencode_package(root, package_path, package_manifest):
            manifest_path = package_path
        components: dict[str, tuple[str, ...]] = {}
        commands_dir = root / ".opencode" / "commands"
        if commands_dir.is_dir():
            components["commands"] = tuple(
                str(path.relative_to(root)) for path in iter_safe_recursive_files(root, commands_dir, "*.md")
            )
        plugin_modules = tuple(
            sorted(
                path.relative_to(root).as_posix()
                for directory in (root / ".opencode" / "plugin", root / ".opencode" / "plugins")
                for path in iter_safe_recursive_files(root, directory, "*")
                if path.suffix in {".js", ".ts", ".tsx", ".mjs", ".cjs"}
            )
        )
        if plugin_modules:
            components["plugin_modules"] = plugin_modules
        mcp_config = manifest.get("mcp")
        if isinstance(mcp_config, dict):
            components["mcp_servers"] = tuple(sorted(str(key) for key in mcp_config))
        package_is_manifest = manifest_path is not None and manifest_path.name == "package.json"
        primary_manifest = package_manifest if package_is_manifest else manifest
        secondary_manifest = manifest if package_is_manifest else package_manifest
        raw_name = (
            primary_manifest.get("name")
            if isinstance(primary_manifest.get("name"), str)
            else secondary_manifest.get("name")
        )
        raw_version = (
            primary_manifest.get("version")
            if isinstance(primary_manifest.get("version"), str)
            else secondary_manifest.get("version")
        )
        metadata: dict[str, str] = {}
        for key in ("description", "repository", "license", "homepage"):
            value = _metadata_value(primary_manifest, key)
            if value is None:
                value = _metadata_value(secondary_manifest, key)
            if value is not None:
                metadata[key] = value

        return OpenCodePackage(
            ecosystem=Ecosystem.OPENCODE,
            package_kind=candidate.package_kind,
            root_path=root,
            manifest_path=manifest_path,
            name=raw_name if isinstance(raw_name, str) else None,
            version=raw_version if isinstance(raw_version, str) else None,
            metadata=metadata,
            components=components,
            raw_manifest=manifest,
            manifest_parse_error=bool(config_errors) or package_manifest_error is not None,
            manifest_parse_error_reason=config_errors[-1][1] if config_errors else package_manifest_error,
            config_errors=tuple(config_errors),
            plugin_sources=plugin_sources,
            mcp_source=mcp_source,
            config_path=config_layers[-1] if config_layers else None,
            package_manifest_error=package_manifest_error,
        )
