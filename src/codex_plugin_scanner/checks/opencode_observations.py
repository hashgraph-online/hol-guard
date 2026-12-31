"""Exact local observations for OpenCode's finite category rubric."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Literal

from ..ecosystems.opencode import OpenCodePackage
from ..ecosystems.types import NormalizedPackage
from ..path_support import is_safe_relative_path
from .ecosystem_common import has_frontmatter

Reason = Literal["file-not-found", "permission-denied", "read-error", "not-object", "invalid-json", "other"]
State = Literal["none", "pass", "fail"]
Kind = Literal["config", "package", "private", "escape", "missing", "not-directory", "command", "mcp"]
CheckKind = Literal["config", "plugins", "commands", "mcp"]
_REASONS = frozenset({"file-not-found", "permission-denied", "read-error", "not-object", "invalid-json"})


@dataclass(frozen=True, slots=True)
class Issue:
    kind: Kind
    path: str
    value: str | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class Observation:
    check: CheckKind
    state: State
    issues: tuple[Issue, ...] = ()
    label: str | None = None


def _config_file(root: Path, path: Path | None) -> str:
    if path is None:
        return "opencode.json"
    return path.relative_to(root).as_posix() if path.is_relative_to(root) else path.name


def _config_path(package: NormalizedPackage) -> Path | None:
    if isinstance(package, OpenCodePackage) and package.config_path is not None:
        return package.config_path
    if package.manifest_path is not None and package.manifest_path.name != "package.json":
        return package.manifest_path
    return None


def observe_config(package: NormalizedPackage) -> Observation:
    config_path = _config_path(package)
    if config_path is None and package.manifest_path is None:
        return Observation("config", "none")
    if package.manifest_parse_error:
        errors = list(package.config_errors if isinstance(package, OpenCodePackage) else ())
        if isinstance(package, OpenCodePackage) and package.package_manifest_error is not None:
            errors.append((package.manifest_path or package.root_path / "package.json", package.package_manifest_error))
        if not errors:
            errors = [(config_path or package.manifest_path, package.manifest_parse_error_reason or "invalid-json")]
        return Observation(
            "config",
            "fail",
            tuple(
                Issue(
                    "package" if path is not None and path.name == "package.json" else "config",
                    _config_file(package.root_path, path),
                    reason=reason if reason in _REASONS else "other",
                )
                for path, reason in errors
            ),
        )
    parsed_path = config_path or package.manifest_path
    return Observation("config", "pass", label=parsed_path.name if parsed_path is not None else "opencode.json")


def _plugin_entries(configured: object) -> list[tuple[int | str, object]]:
    if isinstance(configured, list):
        return list(enumerate(configured))
    if isinstance(configured, dict):
        return list(configured.items())
    return []


def _plugin_reference(entry: object, *, legacy: bool) -> str | None:
    if legacy and isinstance(entry, list) and len(entry) == 2 and isinstance(entry[1], dict):
        entry = entry[0]
    elif not legacy and isinstance(entry, dict):
        entry = entry.get("package")
    return entry if isinstance(entry, str) else None


def _local_plugin(root: Path, source: Path | None, value: str, *, directory_required: bool) -> Issue | None:
    private_path = (
        value.startswith(("/", "\\")) or bool(PureWindowsPath(value).drive) or value.lower().startswith("file:")
    )
    if not private_path and not value.startswith("."):
        return None
    file = _config_file(root, source)
    if private_path or any(ord(char) < 32 for char in value):
        return Issue("private", file)
    base = source.parent.relative_to(root) if source is not None and source.parent.is_relative_to(root) else Path()
    relative = base / value
    if not is_safe_relative_path(root, relative.as_posix()):
        return Issue("escape", file, value)
    target = root / relative
    if not target.exists():
        return Issue("missing", file, value)
    if directory_required and not target.is_dir():
        return Issue("not-directory", file, value)
    return None


def observe_plugins(package: NormalizedPackage) -> Observation:
    manifest = package.raw_manifest
    if all(manifest.get(field) is None for field in ("plugin", "plugins")):
        return Observation("plugins", "none")
    config_sources = package.plugin_sources if isinstance(package, OpenCodePackage) else {}
    issues = []
    for field in ("plugin", "plugins"):
        configured = manifest.get(field)
        sources = config_sources.get(field, {})
        legacy = field == "plugin"
        for key, entry in _plugin_entries(configured):
            value = _plugin_reference(entry, legacy=legacy)
            if value is None:
                continue
            issue = _local_plugin(
                package.root_path,
                sources.get(key, _config_path(package) or package.manifest_path),
                value,
                directory_required=not legacy and isinstance(configured, list),
            )
            if issue is not None:
                issues.append(issue)
    return Observation("plugins", "fail" if issues else "pass", tuple(issues))


def observe_commands(package: NormalizedPackage) -> Observation:
    root = package.root_path
    command_paths = package.components.get("commands", ())
    if not command_paths:
        return Observation("commands", "none")
    issues = []
    for relative_path in command_paths:
        path = root / relative_path
        try:
            content = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if not has_frontmatter(content):
            issues.append(Issue("command", relative_path))
    return Observation("commands", "fail" if issues else "pass", tuple(issues))


def observe_mcp(package: NormalizedPackage) -> Observation:
    mcp = package.raw_manifest.get("mcp")
    if mcp is None:
        return Observation("mcp", "none")
    if isinstance(mcp, dict):
        return Observation("mcp", "pass")
    source = package.mcp_source if isinstance(package, OpenCodePackage) else None
    file = _config_file(package.root_path, source or _config_path(package) or package.manifest_path)
    return Observation("mcp", "fail", (Issue("mcp", file),))


def observe(package: NormalizedPackage) -> tuple[Observation, ...]:
    return observe_config(package), observe_plugins(package), observe_commands(package), observe_mcp(package)
