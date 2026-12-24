"""Select local MCP inputs and track gaps in static coverage."""

import json
import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .mcp_development_files import (
    is_development_file,
    is_launcher,
    is_published,
    published_paths,
    referenced_development_files,
)

_EXCLUDED_DIRS = {
    ".codex-plugin",
    ".git",
    ".next",
    ".turbo",
    ".venv",
    "__pycache__",
    "coverage",
    "node_modules",
    "venv",
}
_SOURCE_SUFFIXES = {".cjs", ".js", ".json", ".jsx", ".mjs", ".py", ".ts", ".tsx"}
_MAX_TARGET_SIZE_BYTES = 1_000_000
_MAX_STATIC_TARGETS = 512
_MAX_DEVELOPMENT_FILES = 4096


@dataclass(frozen=True, slots=True)
class StaticScanTarget:
    read_path: Path
    tool_name: str
    content_type: str


@dataclass(slots=True)
class InputCoverage:
    skipped: bool = False
    truncated: bool = False
    development_files: int = 0

    def walk_error(self, _error: OSError) -> None:
        self.skipped = True


def collect_static_targets(
    plugin_dir: Path, config_path: Path | None, coverage: InputCoverage
) -> tuple[StaticScanTarget, ...]:
    effective_config_path = config_path or plugin_dir / ".mcp.json"
    resolved_config_path = safe_resolved_static_target(plugin_dir, effective_config_path, coverage)
    if resolved_config_path is None:
        return ()

    targets: list[StaticScanTarget] = []
    seen_targets: set[Path] = set()
    source_entry = effective_config_path.suffix == ".py"
    try:
        if resolved_config_path.stat().st_size <= _MAX_TARGET_SIZE_BYTES:
            targets.append(
                StaticScanTarget(
                    read_path=resolved_config_path,
                    tool_name=effective_config_path.name,
                    content_type="mcp-source" if source_entry else "mcp-config",
                )
            )
            seen_targets.add(resolved_config_path)
        else:
            coverage.skipped = True
    except OSError:
        coverage.skipped = True

    default_config_path = plugin_dir / ".mcp.json"
    is_default_config = _same_resolved_path(effective_config_path, default_config_path)
    scan_roots = (plugin_dir,) if is_default_config or source_entry else (resolved_config_path.parent,)
    for scan_root in scan_roots:
        _append_static_source_targets_from_tree(
            plugin_dir=plugin_dir,
            scan_root=scan_root,
            coverage=coverage,
            config_path=resolved_config_path,
            targets=targets,
            seen_targets=seen_targets,
        )

    if not is_default_config and not source_entry and not coverage.truncated:
        _append_static_source_targets(
            plugin_dir=plugin_dir,
            coverage=coverage,
            candidates=_mcp_config_referenced_source_paths(
                plugin_dir=plugin_dir,
                config_path=resolved_config_path,
            ),
            targets=targets,
            seen_targets=seen_targets,
        )
    return tuple(targets)


def _append_static_source_targets_from_tree(
    *,
    plugin_dir: Path,
    scan_root: Path,
    coverage: InputCoverage,
    config_path: Path,
    targets: list[StaticScanTarget],
    seen_targets: set[Path],
) -> None:
    try:
        scan_root.resolve(strict=True).relative_to(plugin_dir.resolve(strict=True))
    except (OSError, RuntimeError, ValueError):
        coverage.skipped = True
        return
    development: list[Path] = []
    launchers: list[Path] = []
    probed = 0
    linked_folders: list[Path] = []
    published = published_paths(scan_root, config_path)
    for root, dirs, files in os.walk(scan_root, topdown=True, onerror=coverage.walk_error):
        dirs[:] = sorted(dir_name for dir_name in dirs if dir_name not in _EXCLUDED_DIRS)
        current_dir = Path(root)
        linked_folders.extend(current_dir / dir_name for dir_name in dirs if (current_dir / dir_name).is_symlink())
        candidates: list[Path] = []
        for file_name in sorted(files):
            candidate = current_dir / file_name
            if candidate == config_path:
                continue
            if candidate.suffix.lower() not in _SOURCE_SUFFIXES:
                probed += not candidate.suffix
                if max(probed, len(launchers)) <= _MAX_DEVELOPMENT_FILES and is_launcher(candidate, plugin_dir):
                    launchers.append(candidate)
                continue
            relative_path = candidate.relative_to(scan_root)
            is_development = is_development_file(relative_path) or (
                published is not None and not is_published(relative_path, published)
            )
            if is_development and len(development) < _MAX_DEVELOPMENT_FILES:
                development.append(candidate)
            else:
                candidates.append(candidate)
        _append_static_source_targets(
            plugin_dir=plugin_dir,
            candidates=candidates,
            discovered=True,
            coverage=coverage,
            targets=targets,
            seen_targets=seen_targets,
        )
        if coverage.truncated:
            return
    # Tests, CI scripts and files left out of the published package are not part of
    # the server unless something it runs leads to them. The package-wide security
    # checks still read all of them.
    referenced = (
        referenced_development_files(
            boundary=plugin_dir,
            scan_root=scan_root,
            config_path=config_path,
            shipped=[target.read_path for target in targets],
            development=development,
            launchers=launchers,
            linked_folders=linked_folders,
        )
        if max(probed, len(launchers)) <= _MAX_DEVELOPMENT_FILES
        else tuple(development)
    )
    coverage.development_files += len(development) - len(referenced)
    _append_static_source_targets(
        plugin_dir=plugin_dir,
        candidates=referenced,
        discovered=True,
        coverage=coverage,
        targets=targets,
        seen_targets=seen_targets,
    )


def _append_static_source_targets(
    *,
    plugin_dir: Path,
    candidates: Iterable[Path],
    discovered: bool = False,
    coverage: InputCoverage,
    targets: list[StaticScanTarget],
    seen_targets: set[Path],
) -> None:
    for candidate in candidates:
        if not isinstance(candidate, Path):
            continue
        if candidate.suffix.lower() not in _SOURCE_SUFFIXES:
            continue
        resolved_file_path = safe_resolved_static_target(plugin_dir, candidate, coverage, optional=not discovered)
        if resolved_file_path is None or resolved_file_path in seen_targets:
            continue
        if len(targets) >= _MAX_STATIC_TARGETS:
            coverage.truncated = True
            coverage.skipped = True
            return
        try:
            if resolved_file_path.stat().st_size > _MAX_TARGET_SIZE_BYTES:
                coverage.skipped = True
                continue
        except OSError:
            coverage.skipped = True
            continue
        targets.append(
            StaticScanTarget(
                read_path=resolved_file_path,
                tool_name=resolved_file_path.name,
                content_type="mcp-source",
            )
        )
        seen_targets.add(resolved_file_path)


def _mcp_config_referenced_source_paths(*, plugin_dir: Path, config_path: Path) -> tuple[Path, ...]:
    try:
        if config_path.stat().st_size > _MAX_TARGET_SIZE_BYTES:
            return ()
        config = json.loads(config_path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return ()

    candidates: list[Path] = []
    for value in _mcp_config_command_values(config):
        raw_path = Path(value)
        if raw_path.suffix.lower() not in _SOURCE_SUFFIXES:
            continue
        if raw_path.is_absolute():
            candidates.append(raw_path)
            continue
        candidates.append(config_path.parent / raw_path)
        candidates.append(plugin_dir / raw_path)
    return tuple(candidates)


def _mcp_config_command_values(config: object) -> tuple[str, ...]:
    servers: list[object] = []
    if isinstance(config, dict):
        servers.append(config)
        for key in ("mcpServers", "servers"):
            collection = config.get(key)
            if isinstance(collection, dict):
                servers.extend(collection.values())
            elif isinstance(collection, list):
                servers.extend(collection)

    values: list[str] = []
    for server in servers:
        if not isinstance(server, dict):
            continue
        command = server.get("command")
        if isinstance(command, str) and command.strip():
            values.append(command.strip())
        args = server.get("args")
        if isinstance(args, list):
            values.extend(arg.strip() for arg in args if isinstance(arg, str) and arg.strip())
    return tuple(values)


def _same_resolved_path(left: Path, right: Path) -> bool:
    try:
        return left.resolve(strict=False) == right.resolve(strict=False)
    except OSError:
        return left == right


def safe_resolved_static_target(
    plugin_dir: Path, target: Path, coverage: InputCoverage | None = None, *, optional: bool = False
) -> Path | None:
    try:
        resolved_root = plugin_dir.resolve(strict=True)
        resolved_target = target.resolve(strict=True)
        resolved_target.relative_to(resolved_root)
        if not stat.S_ISREG(resolved_target.stat().st_mode):
            return None
    except ValueError:
        return None
    except (OSError, RuntimeError) as error:
        # A relative command is tried under both the config directory and the project root.
        if coverage is not None and not (optional and isinstance(error, FileNotFoundError)):
            coverage.skipped = True
        return None
    return resolved_target
