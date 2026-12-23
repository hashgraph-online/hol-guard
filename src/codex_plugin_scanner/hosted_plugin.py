"""Offline layout checks for a single Agents API plugin upload."""

from __future__ import annotations

import hashlib
import io
import json
import stat
import struct
import unicodedata
import zipfile
import zlib
from pathlib import Path

from .path_support import read_bytes_file_within_root

_MANIFEST = ".codex-plugin/plugin.json"
_METADATA_LIMIT = 256 * 1024
_ARCHIVE_LIMIT = 4 * 1024 * 1024
_EXPANDED_LIMIT = 32 * 1024 * 1024
_LAYOUT = "Put one plugin folder at the ZIP root with .codex-plugin/plugin.json directly inside it."
_REPACK = "Rebuild the ZIP using regular files, distinct relative paths and stored or deflated entries."
_LIMIT = "Reduce the archive size, entry count or expansion ratio, then check the ZIP again."


class _LayoutError(Exception):
    def __init__(self, status: str, code: str, guidance: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.guidance = guidance


def _unique(fields: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(fields)
    if len(result) != len(fields):
        raise ValueError
    return result


def _invalid_number(_: str) -> None:
    raise ValueError


def _identity(data: bytes) -> tuple[str, str]:
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_number)
        if isinstance(doc, dict):
            name, description = doc.get("name"), doc.get("description")
            if isinstance(name, str) and isinstance(description, str) and name.strip() and description.strip():
                name.encode("utf-8")
                description.encode("utf-8")
                return name, description
    except (ValueError, RecursionError):
        pass
    raise _LayoutError("invalid", "metadata", "Supply unique JSON fields with a nonempty name and description.")


def _manifest(archive: zipfile.ZipFile) -> bytes:
    entries = archive.infolist()
    if len(entries) > 500 or sum(entry.file_size for entry in entries) > _EXPANDED_LIMIT:
        raise _LayoutError("incomplete", "limits", _LIMIT)
    root = None
    manifest = None
    paths: set[str] = set()
    files: set[str] = set()
    directories: set[str] = set()
    for entry in entries:
        path = entry.orig_filename
        parts = path.removesuffix("/").split("/")
        if len(parts) > 64 or len(path) > 1024 or entry.file_size > 200 * max(1, entry.compress_size):
            raise _LayoutError("incomplete", "limits", _LIMIT)
        kind = stat.S_IFMT(entry.external_attr >> 16)
        if (
            path != entry.filename
            or "\\" in path
            or ":" in path
            or any(ord(ch) < 32 for ch in path)
            or any(not part or part.endswith((" ", ".")) for part in parts)
            or kind not in {0, stat.S_IFDIR if entry.is_dir() else stat.S_IFREG}
            or (entry.is_dir() and entry.file_size != 0)
            or bool(entry.external_attr & 0x10 and not entry.is_dir())
        ):
            raise _LayoutError("invalid", "member", _REPACK)
        if entry.flag_bits & 1 or entry.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
            raise _LayoutError("incomplete", "encoding", _REPACK)
        if root is None:
            root = parts[0]
        if parts[0] != root or (len(parts) == 1 and not entry.is_dir()):
            raise _LayoutError("invalid", "layout", _LAYOUT)
        if len(parts) > 3 and parts[-2:] == _MANIFEST.split("/"):
            raise _LayoutError("invalid", "layout", _LAYOUT)
        key = unicodedata.normalize("NFC", "/".join(parts)).casefold()
        components = key.split("/")
        parents = {"/".join(components[:i]) for i in range(1, len(components))}
        if key in paths or files.intersection(parents) or (not entry.is_dir() and key in directories):
            raise _LayoutError("invalid", "ambiguous", _REPACK)
        paths.add(key)
        directories.update(parents)
        if entry.is_dir():
            directories.add(key)
        else:
            files.add(key)
        # Opening validates the local header against the central directory. Only read the manifest.
        with archive.open(entry) as member:
            if path == f"{root}/{_MANIFEST}":
                if entry.file_size > _METADATA_LIMIT:
                    raise _LayoutError("incomplete", "limits", _LIMIT)
                manifest = member.read(_METADATA_LIMIT + 1)
    if manifest is None:
        raise _LayoutError("invalid", "layout", _LAYOUT)
    return manifest


def _inspect(path: Path, metadata: Path | None, report: dict[str, object]) -> None:
    data = read_bytes_file_within_root(path.parent, path, max_bytes=_ARCHIVE_LIMIT)
    report["sha256"] = hashlib.sha256(data).hexdigest()
    if not data.startswith(b"PK\x03\x04"):
        raise _LayoutError("invalid", "layout", _LAYOUT)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        identity = _identity(_manifest(archive))
    if metadata is not None:
        request = read_bytes_file_within_root(metadata.parent, metadata, max_bytes=_METADATA_LIMIT)
        if _identity(request) != identity:
            raise _LayoutError("invalid", "mismatch", "Match the request name and description to the manifest.")
        report["metadataCompared"] = True


def run_hosted_check(archive: str, metadata: str | None) -> int:
    report: dict[str, object] = {
        "schema": "hosted-plugin-layout.v1",
        "host": "openai-agents-api",
        "layout": f"<folder>/{_MANIFEST}",
        "metadataCompared": False,
        "hooks": "not-tested",
    }
    try:
        _inspect(Path(archive), Path(metadata) if metadata is not None else None, report)
    except _LayoutError as issue:
        report.update(status=issue.status, code=issue.code, guidance=issue.guidance)
    except OSError:
        report.update(status="incomplete", code="input", guidance="Use readable local files within the input limits.")
    except (zipfile.BadZipFile, ValueError, NotImplementedError, RuntimeError, EOFError, zlib.error, struct.error):
        report.update(status="incomplete", code="unreadable", guidance=_REPACK)
    else:
        report.update(status="layout-checked")
    print(json.dumps(report, sort_keys=True))
    return {"invalid": 1, "incomplete": 2}.get(str(report["status"]), 0)
