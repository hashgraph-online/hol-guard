"""OpenCode ecosystem adapter."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..json_comment_stripping import strip_jsonc_comments
from ..path_support import path_entry_exists, read_text_file_within_root, resolves_within_root
from .native_projection import detect_adapter, parse_adapter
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


class OpenCodeAdapter:
    """Adapter for OpenCode plugin repositories."""

    ecosystem_id = Ecosystem.OPENCODE

    def detect(self, root: Path) -> list[PackageCandidate]:
        return detect_adapter(root, self.ecosystem_id)

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        return parse_adapter(candidate)
