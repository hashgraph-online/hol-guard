"""OpenCode ecosystem adapter."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..json_comment_stripping import strip_jsonc_comments
from .base import iter_safe_recursive_dirs, iter_safe_recursive_files
from .types import Ecosystem, NormalizedPackage, PackageCandidate


def _strip_jsonc(text: str) -> str:
    return strip_jsonc_comments(text)


def _parse_opencode_config_text(text: str) -> tuple[dict[str, object] | None, str | None]:
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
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


@dataclass(frozen=True, slots=True)
class OpenCodeCandidate(PackageCandidate):
    config_layers: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class OpenCodePackage(NormalizedPackage):
    config_errors: tuple[tuple[Path, str], ...] = ()
    plugin_sources: dict[str, dict[int | str, Path]] = field(default_factory=dict)
    mcp_source: Path | None = None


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
            candidates.append(
                OpenCodeCandidate(
                    ecosystem=Ecosystem.OPENCODE,
                    package_kind="workspace-bundle",
                    root_path=package_root,
                    manifest_path=layers[-1],
                    detection_reason=f"found {layers[-1].name}",
                    config_layers=layers,
                )
            )

        for opencode_dir in iter_safe_recursive_dirs(root, root, ".opencode"):
            package_root = opencode_dir.parent
            if package_root in configs:
                continue
            candidates.append(
                PackageCandidate(
                    ecosystem=Ecosystem.OPENCODE,
                    package_kind="workspace-bundle",
                    root_path=package_root,
                    manifest_path=None,
                    detection_reason="found .opencode workspace directory",
                )
            )
        return candidates

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        root = candidate.root_path
        manifest_path = candidate.manifest_path
        layers = candidate.config_layers if isinstance(candidate, OpenCodeCandidate) else ()
        layers = layers or ((manifest_path,) if manifest_path else ())
        manifest: dict[str, object] = {}
        config_errors: list[tuple[Path, str]] = []
        plugin_sources: dict[str, dict[int | str, Path]] = {}
        mcp_source = None
        for path in layers:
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
        raw_name = manifest.get("name")
        raw_version = manifest.get("version")

        return OpenCodePackage(
            ecosystem=Ecosystem.OPENCODE,
            package_kind=candidate.package_kind,
            root_path=root,
            manifest_path=manifest_path,
            name=raw_name if isinstance(raw_name, str) else None,
            version=raw_version if isinstance(raw_version, str) else None,
            metadata={
                key: value for key in ("description", "repository") if isinstance((value := manifest.get(key)), str)
            },
            components=components,
            raw_manifest=manifest,
            manifest_parse_error=bool(config_errors),
            manifest_parse_error_reason=config_errors[-1][1] if config_errors else None,
            config_errors=tuple(config_errors),
            plugin_sources=plugin_sources,
            mcp_source=mcp_source,
        )
