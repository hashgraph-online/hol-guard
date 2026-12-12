"""Read packaged Cursor plugins and local marketplace entries without loading them."""

from __future__ import annotations

import json
import os
import re
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.parse import urlsplit

from ..path_support import (
    SECURITY_SCAN_EXCLUDED_DIRS,
    path_entry_exists,
    read_text_file_within_root,
    resolves_within_root,
)
from .base import iter_safe_recursive_dirs
from .types import Ecosystem, NormalizedPackage, PackageCandidate

PLUGIN = ".cursor-plugin/plugin.json"
MARKETPLACE = ".cursor-plugin/marketplace.json"
_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
_MAX_BYTES = 1024 * 1024
_MAX_REFS = 128
_MAX_ENTRIES = 4096
_INSTRUCTIONS = ("skills", "rules", "agents", "commands")
_CONFIGS = (("hooks", "hooks", "hooks/hooks.json"), ("mcpServers", "mcp_files", "mcp.json"))


def _object(root: Path, path: Path) -> dict[str, object] | None:
    if _local_path(root, path.relative_to(root).as_posix()) is None:
        return None
    try:
        value = json.loads(read_text_file_within_root(root, path, max_bytes=_MAX_BYTES))
    except (OSError, ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _local_path(root: Path, reference: object) -> Path | None:
    if not isinstance(reference, str) or not 0 < len(reference) <= 512:
        return None
    if any(character in reference for character in ("\\", ":", "\0")):
        return None
    relative = Path(reference)
    if relative.is_absolute() or ".." in relative.parts:
        return None
    candidate = root / relative
    if not resolves_within_root(root, candidate):
        return None
    try:
        for parent in (candidate, *candidate.parents):
            if parent == root:
                break
            if parent.name in SECURITY_SCAN_EXCLUDED_DIRS or parent.is_symlink():
                return None
    except OSError:
        return None
    return candidate


def _files(root: Path) -> tuple[tuple[Path, ...], tuple[Path, ...], bool]:
    paths: list[Path] = []
    skipped: list[Path] = []
    pending = [root]
    visited = 0
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    visited += 1
                    if visited > _MAX_ENTRIES:
                        return (), (), False
                    if entry.is_symlink() or (
                        entry.name in SECURITY_SCAN_EXCLUDED_DIRS and entry.is_dir(follow_symlinks=False)
                    ):
                        skipped.append(Path(entry.path))
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        paths.append(Path(entry.path))
                    else:
                        skipped.append(Path(entry.path))
        except OSError:
            return (), (), False
    return tuple(sorted(paths)), tuple(skipped), True


def _matches(path: tuple[str, ...], pattern: tuple[str, ...]) -> bool:
    # A complete path is matched. ** can cover zero or more directory levels.
    positions = {0}
    for part in pattern:
        if not positions:
            return False
        if part == "**":
            positions = set(range(min(positions), len(path) + 1))
        else:
            positions = {i + 1 for i in positions if i < len(path) and fnmatchcase(path[i], part)}
    return len(path) in positions


def _may_hide_match(root: Path, skipped: Path, target: Path, pattern: tuple[str, ...]) -> bool:
    # A skipped entry can be a linked directory. Only inspect its path.
    if skipped == target or target in skipped.parents or skipped in target.parents:
        return True
    fixed_parts = []
    for part in pattern:
        if any(character in part for character in "*?["):
            fixed_root = root.joinpath(*fixed_parts)
            return skipped == fixed_root or fixed_root in skipped.parents or skipped in fixed_root.parents
        fixed_parts.append(part)
    return False


def _unpack(value: object) -> list[object]:
    return value if isinstance(value, list) else [value]


def _instruction_files(root: Path, manifest: dict[str, object]) -> tuple[dict[str, tuple[str, ...]], bool]:
    if not any(kind in manifest or (root / kind).is_dir() for kind in _INSTRUCTIONS):
        return {}, True
    paths, skipped, complete = _files(root)
    result: dict[str, tuple[str, ...]] = {}
    for kind in _INSTRUCTIONS:
        if kind not in manifest and not (root / kind).is_dir():
            continue
        references = _unpack(manifest.get(kind, kind))
        if len(references) > _MAX_REFS:
            complete = False
        matches: set[str] = set()
        for reference in references[:_MAX_REFS]:
            target = _local_path(root, reference)
            if target is None or target == root:
                complete = False
                continue
            pattern = target.relative_to(root).parts
            found = {
                path.relative_to(root).as_posix()
                for path in paths
                if (path.name == "SKILL.md" if kind == "skills" else path.suffix in {".md", ".mdc"})
                and (target in path.parents or _matches(path.relative_to(root).parts, pattern))
            }
            matches.update(found)
            if not found or any(_may_hide_match(root, entry, target, pattern) for entry in skipped):
                complete = False
        if matches:
            result[kind] = tuple(sorted(matches))
    return result, complete


def _is_remote(source: object) -> bool:
    if not isinstance(source, str):
        return False
    try:
        url = urlsplit(source)
        return url.scheme in {"https", "http"} and bool(url.netloc)
    except ValueError:
        return False


def _marketplace(root: Path, manifest: dict[str, object]) -> tuple[list[Path], bool]:
    entries = manifest.get("plugins")
    if not isinstance(entries, list):
        return [], False
    children: list[Path] = []
    complete = len(entries) <= _MAX_REFS
    for entry in entries[:_MAX_REFS]:
        source = entry.get("source") if isinstance(entry, dict) else None
        target = _local_path(root, source)
        path = _local_path(root, (target / PLUGIN).relative_to(root).as_posix()) if target is not None else None
        try:
            readable_candidate = path is not None and path.is_file()
        except OSError:
            readable_candidate = False
        if path is None or not readable_candidate:
            complete = False
            continue
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not _NAME.fullmatch(name):
            complete = False
        children.append(path)
    return children, complete


class CursorAdapter:
    ecosystem_id = Ecosystem.CURSOR

    def detect(self, root: Path) -> list[PackageCandidate]:
        candidates: list[PackageCandidate] = []
        paths: list[Path] = []
        manifest_dirs = (root / ".cursor-plugin", *iter_safe_recursive_dirs(root, root, ".cursor-plugin"))
        for directory in dict.fromkeys(manifest_dirs):
            package_root = directory.parent
            paths.append(package_root / PLUGIN)
            marketplace = package_root / MARKETPLACE
            if path_entry_exists(marketplace):
                candidates.append(PackageCandidate(self.ecosystem_id, "marketplace", package_root, marketplace))
                paths.extend(_marketplace(package_root, _object(package_root, marketplace) or {})[0])
        for manifest in dict.fromkeys(paths):
            if path_entry_exists(manifest):
                candidates.append(
                    PackageCandidate(self.ecosystem_id, "single-plugin", manifest.parent.parent, manifest)
                )
        return candidates

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        root = candidate.root_path
        path = candidate.manifest_path or root / PLUGIN
        manifest = _object(root, path)
        data = manifest or {}
        name = data.get("name")
        version = data.get("version")
        metadata: dict[str, str] = {}
        components: dict[str, tuple[str, ...]] = {}
        declarations: list[dict[str, object]] = []
        if candidate.package_kind == "marketplace":
            complete = _marketplace(root, data)[1]
        else:
            components, complete = _instruction_files(root, data)
            for field, key, default in _CONFIGS:
                if field not in data and not path_entry_exists(root / default):
                    continue
                references = _unpack(data.get(field, default))
                if len(references) > _MAX_REFS or (field == "hooks" and isinstance(data.get(field), list)):
                    complete = False
                files: list[str] = []
                for reference in references[:_MAX_REFS]:
                    if isinstance(reference, dict):
                        declarations.append({field: reference})
                        metadata[f"inline_{key}"] = "true"
                        continue
                    target = _local_path(root, reference)
                    payload = _object(root, target) if target is not None else None
                    if payload is None or target is None:
                        complete = False
                        continue
                    declarations.append(payload if field == "mcpServers" or "hooks" in payload else {"hooks": payload})
                    files.append(target.relative_to(root).as_posix())
                if files:
                    components[key] = tuple(dict.fromkeys(files))
        if not complete:
            metadata["components_incomplete"] = "true"
        if candidate.package_kind == "marketplace":
            entries = data.get("plugins")
            if isinstance(entries, list) and any(
                isinstance(entry, dict) and _is_remote(entry.get("source")) for entry in entries[:_MAX_REFS]
            ):
                metadata["remote_entries_unchecked"] = "true"
        return NormalizedPackage(
            ecosystem=self.ecosystem_id,
            package_kind=candidate.package_kind,
            root_path=root,
            manifest_path=path,
            name=name if isinstance(name, str) and _NAME.fullmatch(name) else None,
            version=version if isinstance(version, str) else None,
            metadata=metadata,
            components=components,
            raw_manifest=data,
            manifest_parse_error=manifest is None,
            component_manifests=tuple(declarations),
        )
