"""Paths used to select an install or app verification workspace."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from ..models import HarnessDetection
from .install_targets import sole_harness_name


def _normalize_explicit_workspace_path(value: str | None) -> Path | None:
    """Drop sentinel workspace strings and trailing `/None` path segments."""

    if value is None:
        return None
    stripped = value.strip()
    if not stripped or stripped.lower() in {"none", "null"}:
        return None
    path = Path(stripped).expanduser()
    if path.name == "None":
        path = path.parent
        if not str(path).strip():
            return None
    try:
        return path.resolve()
    except OSError:
        return path


_INSTALL_WORKSPACE_COMMANDS = frozenset({"install", "uninstall"})

_PROJECT_ROOT_MARKERS = (
    ".git",
    "pyproject.toml",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
)


def _requested_install_harness(args: argparse.Namespace) -> str | None:
    if bool(getattr(args, "all", False)):
        return None
    return sole_harness_name(getattr(args, "harness", None))


def _workspace_from_cursor_project_dir() -> Path | None:
    project_dir = os.environ.get("CURSOR_PROJECT_DIR", "").strip()
    if not project_dir:
        return None
    return _normalize_explicit_workspace_path(project_dir)


def _workspace_has_project_markers(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return any((resolved / marker).exists() for marker in _PROJECT_ROOT_MARKERS)


def detected_workspace(detection: HarnessDetection, cwd: Path, home: Path) -> Path | None:
    # Grok inventories instructions too. Only project settings should bind
    # a hook to this directory, even if the settings directory is a link.
    root = cwd
    if detection.harness == "grok":
        if cwd == home:
            return None
        try:
            root = (cwd / ".grok").resolve()
        except (OSError, RuntimeError):
            return None
        if root == cwd or not root.is_relative_to(cwd) or not root.is_dir():
            return None
    for config_path in detection.config_paths:
        try:
            path = Path(config_path).expanduser()
            # An instruction symlink can point into the settings directory.
            if detection.harness == "grok" and not path.is_relative_to(cwd / ".grok"):
                continue
            resolved_path = path.resolve()
        except (OSError, RuntimeError):
            continue
        if resolved_path.is_relative_to(root):
            return cwd
    return None
