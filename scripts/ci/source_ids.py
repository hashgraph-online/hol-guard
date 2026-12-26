"""Identify physical, nonlinked build inputs; unknown identity forces a cold build."""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import math
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from functools import partial
from pathlib import Path
from typing import TypedDict

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci.source_dates import dating_supported, descriptor_walk_supported, open_for_date, set_date
from scripts.ci.source_workers import call_each

RECORD = "source-ids.json"
RECORD_VERSION = 2
MAX_RECORD_BYTES = 32 * 1024 * 1024
UNCHANGED = 1_500_000_000
IGNORED = tuple(
    f":(exclude,glob){pattern}"
    for pattern in ("rust/target/**", "**/__pycache__/**", "**/.venv/**", "**/node_modules/**")
)
ATTRIBUTES = ".gitattributes"
_FILE_ID = re.compile(r"file [0-9]+ [a-f0-9]{64}")
_DIRECTORY_ID = re.compile(r"dir [a-f0-9]{64}")


class SourceIdentityError(ValueError):
    """The checkout or compiler record cannot be identified for reuse."""


class SourceRecord(TypedDict):
    version: int
    time: float
    reusable: bool
    ids: dict[str, str]


def _diagnose(error: BaseException) -> None:
    # Only static reasons are logged; exception messages may contain paths.
    reasons = (
        "invalid source path|invalid checkout root|linked or non-directory source ancestor|checkout identity changed|so"
        "urce ancestor identity changed|source open identity changed|source ancestry changed|source identity changed|no"
        "nregular or shared source file|unmerged or nonregular indexed source|invalid source directory|invalid source r"
        "ecord file|snapshot open identity changed|source record identity changed|oversized source record|invalid nativ"
        "e cache identity|unknown native cache identity|initial snapshot not reusable|native cache source identity chan"
        "ged|Windows birthtime unavailable"
    )
    reason = "source identity data unavailable"
    if isinstance(error, SourceIdentityError) and str(error) in reasons.split("|"):
        reason = str(error)
    elif isinstance(error, OSError):
        reason = "filesystem error: " + errno.errorcode.get(error.errno or 0, "UNKNOWN")
    print(f"::warning::Native cache source identity reason: {reason}", file=sys.stderr)


def _git(root: Path, *arguments: str) -> str:
    result = subprocess.run(["git", *arguments], cwd=root, check=True, stdout=subprocess.PIPE)
    return result.stdout.decode("utf-8", "surrogateescape")


def _relative(name: str) -> bool:
    path = Path(name)
    return (
        bool(name)
        and "\0" not in name
        and (os.name != "nt" or "\\" not in name)
        and not (path.is_absolute() or path.drive)
        and all(part not in {"", ".", ".."} for part in name.split("/"))
    )


def _linked(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def _anchor_identity(info: os.stat_result) -> tuple[int, int, int]:
    return (info.st_dev, info.st_ino, info.st_mode)


Observation = tuple[os.stat_result, tuple[tuple[int, int, int], ...]]
Opened = tuple[int, os.stat_result]


def _observe_path(root: Path, name: str) -> Observation:
    if not _relative(name):
        raise SourceIdentityError("invalid source path")
    current = root
    root_info = root.lstat()
    if _linked(root_info) or not stat.S_ISDIR(root_info.st_mode):
        raise SourceIdentityError("invalid checkout root")
    ancestors = [_anchor_identity(root_info)]
    parts = name.split("/")
    for index, part in enumerate(parts):
        current /= part
        info = current.lstat()
        if _linked(info) or (index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode)):
            raise SourceIdentityError("linked or non-directory source ancestor")
        if index < len(parts) - 1:
            ancestors.append(_anchor_identity(info))
    return info, tuple(ancestors)


def _identity(info: os.stat_result, *, across_open: bool = False) -> tuple[int, ...]:
    # CPython 3.12 Windows lstat aliases creation time to ctime; fstat uses actual change time.
    stamp = getattr(info, "st_birthtime_ns", None) if across_open and os.name == "nt" else info.st_ctime_ns
    if type(stamp) is not int:
        raise SourceIdentityError("Windows birthtime unavailable")
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, stamp)


@contextmanager
def _opened_source(root: Path, name: str, observed: Observation, dating: bool = False) -> Iterator[Opened]:
    """Bind physical reads and dates to the observed checkout and ancestor identities."""
    info, ancestors = observed
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with ExitStack() as stack:

        def opened(path: str, mode: int, parent: int | None = None) -> int:
            fd = os.open(path, mode) if parent is None else os.open(path, mode, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd

        if descriptor_walk_supported():
            directory = flags | os.O_DIRECTORY
            parent = opened(root.anchor, directory)
            for part in root.parts[1:]:
                parent = opened(part, directory, parent)
            if _anchor_identity(os.fstat(parent)) != ancestors[0]:
                raise SourceIdentityError("checkout identity changed")
            parts = name.split("/")
            for part, expected in zip(parts[:-1], ancestors[1:], strict=True):
                parent = opened(part, directory, parent)
                if _anchor_identity(os.fstat(parent)) != expected:
                    raise SourceIdentityError("source ancestor identity changed")
            fd = opened(parts[-1], directory if stat.S_ISDIR(info.st_mode) else flags, parent)
        elif dating:
            fd = open_for_date(root / name)
            stack.callback(os.close, fd)
        else:
            fd = opened(str(root / name), flags)
        opened_info = os.fstat(fd)
        if _identity(opened_info, across_open=True) != _identity(info, across_open=True):
            raise SourceIdentityError("source open identity changed")
        current, current_ancestors = _observe_path(root, name)
        if _identity(current) != _identity(info) or current_ancestors != ancestors:
            raise SourceIdentityError("source ancestry changed")
        yield fd, opened_info


def _regular_id(root: Path, name: str, observed: Observation) -> str:
    info, ancestors = observed
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise SourceIdentityError("nonregular or shared source file")
    with _opened_source(root, name, observed) as (fd, opened_info):
        with os.fdopen(fd, "rb", closefd=False) as stream:
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(256 * 1024), b""):
                digest.update(chunk)
        current, current_ancestors = _observe_path(root, name)
        if (
            _identity(os.fstat(fd)) != _identity(opened_info)
            or _identity(current) != _identity(info)
            or current_ancestors != ancestors
        ):
            raise SourceIdentityError("source identity changed")
    return f"file {stat.S_IMODE(info.st_mode)} {digest.hexdigest()}"


def file_ids(root: Path, paths: Sequence[str] = ()) -> dict[str, str]:
    root = root.resolve(strict=True)
    reported = Path(_git(root, "rev-parse", "--show-toplevel").rstrip("\r\n"))
    if not reported.is_absolute() or not reported.samefile(root):
        raise SourceIdentityError("checkout identity changed")
    scope = ("--", *(paths or (".",)), *IGNORED)
    names: set[str] = set()
    for entry in filter(None, _git(root, "ls-files", "-z", "--stage", *scope).split("\0")):
        described, _, name = entry.partition("\t")
        mode, _content, stage = described.split(" ")
        if stage != "0" or mode not in {"100644", "100755"} or name in names:
            raise SourceIdentityError("unmerged or nonregular indexed source")
        names.add(name)
    names.update(filter(None, _git(root, "ls-files", "-z", "--others", *scope).split("\0")))
    listed = sorted(names)
    ids = call_each(partial(_present_id, root), [(name,) for name in listed])
    return {name: content for name, content in zip(listed, ids, strict=True) if content is not None}


def _present_id(root: Path, name: str) -> str | None:
    try:
        observed = _observe_path(root, name)
    except FileNotFoundError:
        return None
    return _regular_id(root, name, observed)


def _directory_names(root: Path, starts: Iterable[Path]) -> set[str]:
    """Include empty generated directories, not only parents of Git-listed files."""
    names: set[str] = set()

    def fail(error: OSError) -> None:
        raise error

    for start in starts:
        if not start.exists():
            continue
        for directory, children, _files in os.walk(start, topdown=True, onerror=fail, followlinks=False):
            base = Path(directory)
            relative = base.relative_to(root).as_posix()
            if relative != ".":
                if not stat.S_ISDIR(_observe_path(root, relative)[0].st_mode):
                    raise SourceIdentityError("invalid source directory")
                names.add(relative)
            children[:] = [
                child
                for child in children
                if child not in {".git", "__pycache__", ".venv", "node_modules"}
                and (base / child).relative_to(root).as_posix() != "rust/target"
            ]
            for child in children:
                name = (base / child).relative_to(root).as_posix()
                if not stat.S_ISDIR(_observe_path(root, name)[0].st_mode):
                    raise SourceIdentityError("invalid source directory")
    return names


def directory_ids(files: Mapping[str, str], directories: Iterable[str] = ()) -> dict[str, str]:
    below: dict[str, list[str]] = {}
    for name, content in sorted([*files.items(), *((directory, "directory") for directory in directories)]):
        parent = name
        if content == "directory":
            below.setdefault(name, [])
        while parent:
            parent = parent.rpartition("/")[0]
            below.setdefault(parent, []).append(f"{name}\0{content}\0")
    return {
        name: "dir " + hashlib.sha256("".join(entries).encode("utf-8", "surrogateescape")).hexdigest()
        for name, entries in below.items()
        if name
    }


def source_ids(root: Path) -> dict[str, str]:
    root = root.resolve(strict=True)
    files = file_ids(root)
    return {**files, **directory_ids(files, _directory_names(root, [root]))}


def exact_identity(root: Path, patterns: Iterable[str], *, diagnose: bool = False) -> tuple[str, bool]:
    """Name a complete exact cache entry, or a unique nonreusable miss."""
    try:
        root = root.resolve(strict=True)
        scope = sorted(patterns)
        paths = [pattern.removesuffix("/**") for pattern in scope]
        files = file_ids(root, [*paths, f":(glob)**/{ATTRIBUTES}"])
        directories = _directory_names(root, [root / path for path in paths if (root / path).is_dir()])
        listed = json.dumps(
            {"scope": scope, "ids": sorted({**files, **directory_ids(files, directories)}.items())},
            separators=(",", ":"),
        )
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        if diagnose:
            _diagnose(error)
        return secrets.token_hex(32), False
    return hashlib.sha256(listed.encode()).hexdigest(), True


def key(root: Path, patterns: Iterable[str]) -> str:
    return exact_identity(root, patterns)[0]


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SourceIdentityError("duplicate source record field")
        result[key] = value
    return result


def _read_identity_file(path: Path, limit: int) -> bytes:
    info = path.lstat()
    if _linked(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise SourceIdentityError("invalid source record file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened_info = os.fstat(stream.fileno())
        if _identity(opened_info, across_open=True) != _identity(info, across_open=True):
            raise SourceIdentityError("snapshot open identity changed")
        data = stream.read(limit + 1)
        if _identity(os.fstat(stream.fileno())) != _identity(opened_info) or _identity(path.lstat()) != _identity(info):
            raise SourceIdentityError("source record identity changed")
    if len(data) > limit:
        raise SourceIdentityError("oversized source record")
    return data


def read_record(path: Path) -> SourceRecord:
    """Read a bounded, complete v2 source record suitable for compiler-state reuse."""
    try:
        row = json.loads(_read_identity_file(path, MAX_RECORD_BYTES), object_pairs_hook=_unique_pairs)
    except (ValueError, RecursionError) as error:
        raise SourceIdentityError("invalid source record JSON") from error
    if (
        not isinstance(row, dict)
        or set(row) != {"version", "time", "reusable", "ids"}
        or type(row["version"]) is not int
        or row["version"] != RECORD_VERSION
        or row["reusable"] is not True
        or type(row["time"]) not in {int, float}
        or not 0 < row["time"] < 4_102_444_800
        or not math.isfinite(row["time"])
        or not isinstance(row["ids"], dict)
        or not row["ids"]
    ):
        raise SourceIdentityError("unknown or invalid source record")
    ids: dict[str, str] = {}
    for name, content in row["ids"].items():
        if (
            not isinstance(name, str)
            or not _relative(name)
            or not isinstance(content, str)
            or not (_FILE_ID.fullmatch(content) or _DIRECTORY_ID.fullmatch(content))
        ):
            raise SourceIdentityError("invalid source record identity")
        ids[name] = content
    return {"version": RECORD_VERSION, "time": float(row["time"]), "reusable": True, "ids": ids}


def capture(root: Path) -> dict[str, str] | None:
    try:
        return source_ids(root)
    except (OSError, ValueError, subprocess.CalledProcessError):
        return None


def _write_json_atomic(path: Path, value: object) -> None:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(value, stream)
        except BaseException:
            stream.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _write_record(profile: Path, ids: Mapping[str, str] | None) -> None:
    record = {"version": RECORD_VERSION, "time": time.time(), "reusable": bool(ids), "ids": ids or {}}
    _write_json_atomic(profile / RECORD, record)


def record(root: Path, profile: Path) -> None:
    _write_record(profile, capture(root))


def record_verified(root: Path, profile: Path, before: Mapping[str, str] | None) -> bool:
    """Only admit a dated build when its before/after physical source identities match."""
    after = capture(root) if before is not None else None
    verified = before is not None and before == after
    _write_record(profile, after if verified else None)
    return verified


def _attributes(ids: Mapping[str, str]) -> dict[str, str]:
    return {name: content for name, content in ids.items() if name.rpartition("/")[2] == ATTRIBUTES}


def _touch_source(root: Path, name: str, observed: Observation, date: float) -> None:
    if not dating_supported() or not _relative(name):
        raise SourceIdentityError("descriptor-bound source timestamps unavailable")
    with _opened_source(root, name, observed, dating=True) as (fd, _opened_info):
        set_date(fd, date)


def date_sources(root: Path, profiles: Iterable[Path], *, expected: Mapping[str, str] | None = None) -> int:
    """Only backdate verified identities shared by every saved state; on any failure the caller discards them all."""
    records: list[SourceRecord] = []
    for profile in profiles:
        if (profile / RECORD).exists():
            records.append(read_record(profile / RECORD))
        elif any((profile / name).exists() for name in (".fingerprint", "build", "deps", "incremental")):
            raise SourceIdentityError("compiler state missing source record")
    if not records:
        return 0
    if not dating_supported():
        raise SourceIdentityError("descriptor-bound source timestamps unavailable")
    root = root.resolve(strict=True)
    changed = max(time.time(), *(entry["time"] + 1 for entry in records))
    ids = source_ids(root)
    if expected is not None and ids != expected:
        raise SourceIdentityError("source changed before dating")
    unchanged = {name for name, content in ids.items() if all(entry["ids"].get(name) == content for entry in records)}
    if any(_attributes(entry["ids"]) != _attributes(ids) for entry in records):
        unchanged.clear()

    def observed(again: bool = True) -> list[tuple[str, Observation, float]]:
        # Reject unsafe files before dating any; a lost worker may have dated some, so then observe again.
        if again and source_ids(root) != ids:
            raise SourceIdentityError("source changed before dating")
        dated: list[tuple[str, Observation, float]] = []
        for name in ids:
            info, ancestors = _observe_path(root, name)
            if not (stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)):
                raise SourceIdentityError("source identity changed")
            dated.append((name, (info, ancestors), UNCHANGED if name in unchanged else changed))
        return dated

    call_each(partial(_touch_source, root), observed(again=False), renew=observed)
    return len(unchanged)


def write_snapshot(root: Path, path: Path, patterns: Sequence[str]) -> tuple[str, bool]:
    """Store the exact input scope and identity for later cache selection and output verification."""
    digest, reusable = exact_identity(root, patterns, diagnose=True)
    snapshot = {"version": RECORD_VERSION, "patterns": list(patterns), "digest": digest, "reusable": reusable}
    _write_json_atomic(path, snapshot)
    return digest, reusable


def verify_snapshot(root: Path, path: Path, expected_digest: str) -> None:
    """Refuse cache selection or output when the original key and physical scope differ."""
    try:
        row = json.loads(_read_identity_file(path, 64 * 1024), object_pairs_hook=_unique_pairs)
    except (ValueError, RecursionError) as error:
        if isinstance(error, SourceIdentityError):
            raise
        raise SourceIdentityError("invalid native cache identity") from error
    if isinstance(row, dict) and row.get("reusable") is False:
        raise SourceIdentityError("initial snapshot not reusable")
    if (
        not isinstance(row, dict)
        or set(row) != {"version", "patterns", "digest", "reusable"}
        or type(row["version"]) is not int
        or row["version"] != RECORD_VERSION
        or row["reusable"] is not True
        or not isinstance(row["patterns"], list)
        or not row["patterns"]
        or not all(isinstance(value, str) and value for value in row["patterns"])
        or not isinstance(row["digest"], str)
        or re.fullmatch(r"[a-f0-9]{64}", row["digest"]) is None
        or row["digest"] != expected_digest
    ):
        raise SourceIdentityError("unknown native cache identity")
    digest, reusable = exact_identity(root, row["patterns"], diagnose=True)
    if not reusable or digest != row["digest"]:
        raise SourceIdentityError("native cache source identity changed")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print or verify the exact physical content key of some paths.")
    parser.add_argument("patterns", nargs="*", help="a file, or a directory followed by /**")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--snapshot", type=Path, help="retain the exact scope and digest for later checks")
    mode.add_argument("--verify-snapshot", type=Path, help="verify the original scope and digest")
    parser.add_argument("--expected-digest", help="the original cache key digest")
    arguments = parser.parse_args(argv)
    if arguments.verify_snapshot is not None:
        if arguments.patterns or arguments.expected_digest is None:
            parser.error("verification requires the original digest and retained source scope")
        try:
            verify_snapshot(Path.cwd(), arguments.verify_snapshot, arguments.expected_digest)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            _diagnose(error)
            print("::error::Native cache source identity could not be verified.", file=sys.stderr)
            return 1
        return 0
    if not arguments.patterns or arguments.expected_digest is not None:
        parser.error("source scope is required for cache identity creation")
    if arguments.snapshot is not None:
        digest, reusable = write_snapshot(Path.cwd(), arguments.snapshot, arguments.patterns)
    else:
        digest, reusable = exact_identity(Path.cwd(), arguments.patterns, diagnose=True)
    print(f"sources={digest}")
    print(f"sources-reusable={str(reusable).lower()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
