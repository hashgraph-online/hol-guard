"""Shared path validation and normalization helpers."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from urllib.parse import urlparse

REMOTE_PREFIXES = ("https://", "git+", "github://")
DEFAULT_SAFE_READ_LIMIT_BYTES = 1_048_576
SECURITY_SCAN_EXCLUDED_DIRS = frozenset(
    {"node_modules", ".git", "dist", ".next", "coverage", ".turbo", "__pycache__", ".venv", "venv"}
)

# Shared filename allowlist for license checks and safe autofix; no arbitrary suffixes.
LICENSE_FILENAMES = tuple(
    f"{stem}{suffix}"
    for stem in ("LICENSE", "LICENCE", "COPYING", "license", "licence", "copying")
    for suffix in ("", ".md", ".txt", ".rst")
)


def path_entry_exists(path: Path) -> bool:
    """Return whether a directory entry exists without following its final link."""
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        # An unreadable entry is security-relevant and must reach the safe reader.
        return True
    return True


def read_text_file_within_root(
    root: Path,
    candidate: Path,
    *,
    max_bytes: int = DEFAULT_SAFE_READ_LIMIT_BYTES,
    encoding: str = "utf-8",
    errors: str = "strict",
    expected_identity: tuple[int, int] | None = None,
) -> str:
    """Read a bounded regular file without following symbolic links."""
    if expected_identity is None:
        raw = read_bytes_file_within_root(root, candidate, max_bytes=max_bytes)
    else:
        raw = read_bytes_file_within_root(root, candidate, max_bytes=max_bytes, expected_identity=expected_identity)
    return raw.decode(encoding, errors=errors)


def read_bytes_file_within_root(
    root: Path, candidate: Path, *, max_bytes: int, expected_identity: tuple[int, int] | None = None
) -> bytes:
    """Read the checked descriptor once, including binary inputs.

    A caller that has already observed a regular file may bind this read
    directly to its device/inode identity, rather than a new path observation.
    """
    resolved_root = root.resolve(strict=True)
    metadata = candidate.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise OSError(f"not a regular file: {candidate}")
    resolved_candidate = candidate.resolve(strict=True)
    try:
        resolved_candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise OSError(f"file escapes root: {candidate}") from exc
    if metadata.st_size > max_bytes:
        raise OSError(f"file exceeds {max_bytes} bytes: {candidate}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(candidate, flags)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            raise OSError(f"not a regular file: {candidate}")
        identity = (opened.st_dev, opened.st_ino)
        if identity != (metadata.st_dev, metadata.st_ino) or (
            expected_identity is not None and identity != expected_identity
        ):
            raise OSError(f"file changed while opening: {candidate}")
        if opened.st_size > max_bytes:
            raise OSError(f"file exceeds {max_bytes} bytes: {candidate}")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            raw = handle.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise OSError(f"file exceeds {max_bytes} bytes: {candidate}")
        return raw
    finally:
        os.close(descriptor)


def is_remote_reference(value: str) -> bool:
    return value.startswith(REMOTE_PREFIXES)


def is_dot_relative_path(value: str) -> bool:
    return value.startswith("./")


def resolves_within_root(root: Path, candidate: Path, *, require_exists: bool = False) -> bool:
    try:
        resolved_root = root.resolve()
        resolved_candidate = candidate.resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    try:
        resolved_candidate.relative_to(resolved_root)
    except ValueError:
        return False
    return not (require_exists and not resolved_candidate.exists())


def is_safe_relative_path(
    root: Path,
    value: str,
    *,
    require_prefix: bool = False,
    require_exists: bool = False,
) -> bool:
    candidate = Path(value)
    if candidate.is_absolute():
        return False
    if require_prefix and not is_dot_relative_path(value):
        return False
    return resolves_within_root(root, root / candidate, require_exists=require_exists)


def iter_safe_matching_files(root: Path, base_dir: Path, pattern: str) -> tuple[Path, ...]:
    try:
        resolved_root = root.resolve()
    except OSError:
        return ()
    if not base_dir.is_dir() or not resolves_within_root(resolved_root, base_dir, require_exists=True):
        return ()
    return tuple(
        candidate
        for candidate in sorted(base_dir.glob(pattern))
        if candidate.is_file() and resolves_within_root(resolved_root, candidate, require_exists=True)
    )


def normalize_codex_relative_path(value: str) -> str:
    if not value or is_remote_reference(value):
        return value
    if urlparse(value).scheme or Path(value).is_absolute():
        return value
    if value.startswith("./") or value.startswith("../"):
        return value
    return f"./{value}"
