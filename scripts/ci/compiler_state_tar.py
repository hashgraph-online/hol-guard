"""Validate and unpack a digest-verified compiler-state tar in private scratch."""

from __future__ import annotations

import os
import re
import shutil
import stat
import tarfile
from decimal import Decimal
from pathlib import Path
from typing import Any, BinaryIO, cast

from scripts.ci import source_ids

STATE_DIRECTORIES = (".fingerprint", "build", "deps", "incremental")
STATE_ENTRIES = (*STATE_DIRECTORIES, source_ids.RECORD)
MAX_STATE_BYTES = 32 * 1024**3
MAX_STATE_MEMBERS = 250_000
MAX_STATE_DEPTH = 32
MAX_EXPANDED_BYTES = MAX_STATE_BYTES + 512 * 1024**2
MAX_TAR_PADDING = 1024**2
MAX_METADATA_HEADER_BYTES = 64 * 1024
MAX_METADATA_BYTES = 256 * 1024**2
MAX_METADATA_COUNT = 250_000
MAX_METADATA_DEPTH = 4


class MetadataBudget:
    """Bound extension headers before tarfile reads or recursively parses them."""

    def __init__(self) -> None:
        self.count = 0
        self.bytes = 0
        self.depth = 0

    def enter(self, member: tarfile.TarInfo) -> None:
        self.count += 1
        self.bytes += member.size
        self.depth += 1
        if (
            not 0 <= member.size <= MAX_METADATA_HEADER_BYTES
            or self.count > MAX_METADATA_COUNT
            or self.bytes > MAX_METADATA_BYTES
            or self.depth > MAX_METADATA_DEPTH
        ):
            raise tarfile.ReadError("compiler-state extension header exceeds its limit")


class StrictTarInfo(tarfile.TarInfo):
    def _proc_member(self, archive: tarfile.TarFile) -> tarfile.TarInfo:
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise tarfile.ReadError("sparse compiler-state member")
        # A global PAX map is copied by tarfile into every later member.
        # The trusted producer uses per-entry metadata; refuse global maps
        # before reading their body rather than amplifying them across files.
        if self.type == tarfile.XGLTYPE:
            raise tarfile.ReadError("global PAX compiler-state header is unsupported")
        if self.type not in {
            tarfile.GNUTYPE_LONGNAME,
            tarfile.GNUTYPE_LONGLINK,
            tarfile.XHDTYPE,
            tarfile.SOLARIS_XHDTYPE,
        }:
            return super()._proc_member(archive)
        budget = getattr(archive, "_compiler_metadata_budget", None)
        if budget is None:
            budget = MetadataBudget()
            cast(Any, archive)._compiler_metadata_budget = budget
        budget.enter(self)
        try:
            return super()._proc_member(archive)
        finally:
            budget.depth -= 1

    # PAX sparse variants can parse additional blocks before yielding a
    # visible member. Refuse these before the stdlib consumes those blocks.
    def _proc_gnusparse_00(self, *_args: Any) -> None:
        raise tarfile.ReadError("sparse compiler-state member")

    def _proc_gnusparse_01(self, *_args: Any) -> None:
        raise tarfile.ReadError("sparse compiler-state member")

    def _proc_gnusparse_10(self, *_args: Any) -> None:
        raise tarfile.ReadError("sparse compiler-state member")

    @classmethod
    def fromtarfile(cls, tar: tarfile.TarFile) -> tarfile.TarInfo:
        try:
            return super().fromtarfile(tar)
        except tarfile.EOFHeaderError:
            raise
        except tarfile.HeaderError as error:
            raise tarfile.ReadError("invalid compiler-state header") from error


def _part_valid(part: str) -> bool:
    # Cargo's state uses ordinary filenames. Refuse ambiguous Windows names on
    # every host, including alternate streams, reserved devices and aliases.
    return (
        re.fullmatch(r"[A-Za-z0-9_.+@-]+", part) is not None
        and part not in {".", ".."}
        and not part.endswith(".")
        and re.fullmatch(r"(?i:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])", part.split(".", 1)[0]) is None
    )


def plain(path: Path, *, directory: bool) -> bool:
    info = path.lstat()
    # Windows junctions may have a directory mode without being directories
    # under our control. Never traverse any reparse point.
    if getattr(info, "st_file_attributes", 0) & 0x400:
        return False
    return stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)


class StateBudget:
    def __init__(self) -> None:
        self.members = 0
        self.bytes = 0

    def take(self, name: str, size: int) -> None:
        self.members += 1
        self.bytes += size
        if (
            size < 0
            or self.members > MAX_STATE_MEMBERS
            or self.bytes > MAX_STATE_BYTES
            or name.count("/") >= MAX_STATE_DEPTH
        ):
            raise ValueError("compiler-state size, count or depth exceeds its limit")


class BoundedTarInput:
    """Bound all decompressed bytes, including metadata and tar padding."""

    def __init__(self, source: BinaryIO) -> None:
        self.source = source
        self.remaining = MAX_EXPANDED_BYTES

    def read(self, size: int) -> bytes:
        data = self.source.read(min(size, self.remaining + 1))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError("compiler-state expanded tar exceeds its limit")
        return data


def extract(source: BinaryIO, unpacked: Path) -> None:
    """Extract a verified archive into a new private directory, not the profile."""
    unpacked.mkdir()
    directories: dict[Path, tuple[int, int]] = {}
    regular: dict[str, tuple[Path, int, int]] = {}
    seen: set[tuple[str, ...]] = set()
    budget = StateBudget()
    with tarfile.open(fileobj=BoundedTarInput(source), mode="r|", tarinfo=StrictTarInfo) as archive:
        while (member := archive.next()) is not None:
            budget.take(member.name, member.size)
            parts = member.name.split("/")
            if (
                parts[0] not in STATE_ENTRIES
                or (
                    parts[0] == source_ids.RECORD
                    and (
                        len(parts) != 1
                        or member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE}
                        or not 0 < member.size <= source_ids.MAX_RECORD_BYTES
                    )
                )
                or not all(map(_part_valid, parts))
                or member.type not in {tarfile.DIRTYPE, tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.LNKTYPE}
                or member.sparse is not None
                or any(key.startswith("GNU.sparse.") for key in member.pax_headers)
                or (member.isdir() and (member.size != 0 or member.mode & 0o700 != 0o700))
            ):
                raise ValueError("invalid compiler-state member")
            key = tuple(part.casefold() for part in parts)
            if key in seen:
                raise ValueError("duplicate compiler-state member")
            seen.add(key)
            target = unpacked.joinpath(*parts)
            if target.parent != unpacked and target.parent not in directories:
                raise ValueError("compiler-state parent is absent")
            if member.isdir():
                target.mkdir()
                directories[target] = (member.mode & 0o777, _mtime_ns(member))
            elif member.islnk():
                # Cargo hardlinks build scripts. Preserve link identity only
                # to a prior verified regular member in this same state tree.
                linked = regular.get(member.linkname)
                if (
                    linked is None
                    or member.linkname.split("/", 1)[0] != parts[0]
                    or member.size != 0
                    or len(parts) == 1
                ):
                    raise ValueError("invalid compiler-state hardlink")
                original, original_mode, original_mtime = linked
                if (
                    not plain(original, directory=False)
                    or member.mode & 0o777 != original_mode
                    or _mtime_ns(member) != original_mtime
                ):
                    raise ValueError("compiler-state hardlink identity differs")
                os.link(original, target)
            else:
                if len(parts) == 1 and parts[0] != source_ids.RECORD:
                    raise ValueError("compiler-state root is not a directory")
                body = archive.extractfile(member)
                if body is None:
                    raise ValueError("compiler-state file has no body")
                with body, target.open("xb") as output:
                    shutil.copyfileobj(body, output)
                mode, mtime = member.mode & 0o777, _mtime_ns(member)
                os.chmod(target, mode)
                os.utime(target, ns=(mtime, mtime))
                regular[member.name] = (target, mode, mtime)
            # We never ask tarfile to resolve links or revisit earlier members.
            # Its streaming reader otherwise retains each member and PAX map.
            archive.members.clear()
        # The parser consumed the first zero header. Require the second and
        # only zero padding to EOF; do not silently ignore extra members.
        padding = 0
        while block := archive.fileobj.read(1024 * 1024):
            if any(block):
                raise ValueError("unexpected data after compiler-state archive")
            padding += len(block)
            if padding > MAX_TAR_PADDING:
                raise ValueError("compiler-state archive padding exceeds its limit")
        if padding < tarfile.BLOCKSIZE:
            raise ValueError("missing compiler-state end marker")
    if {path.name for path in unpacked.iterdir()} != set(STATE_ENTRIES):
        raise ValueError("compiler-state directories or source record are incomplete")
    for path, (mode, mtime) in reversed(tuple(directories.items())):
        os.utime(path, ns=(mtime, mtime))
        os.chmod(path, mode)


def _mtime_ns(member: tarfile.TarInfo) -> int:
    # POSIX PAX keeps subsecond timestamps used by Cargo fingerprints.
    value = Decimal(member.pax_headers.get("mtime", str(member.mtime)))
    return int(value * 1_000_000_000)


def validate_stage(unpacked: Path) -> None:
    if not plain(unpacked, directory=True) or {path.name for path in unpacked.iterdir()} != set(STATE_ENTRIES):
        raise ValueError("compiler-state directories or source record are incomplete")
    budget = StateBudget()
    pending = [unpacked]
    while pending:
        parent = pending.pop()
        seen: set[str] = set()
        for child in parent.iterdir():
            info = child.lstat()
            budget.take(child.relative_to(unpacked).as_posix(), info.st_size if stat.S_ISREG(info.st_mode) else 0)
            alias = child.name.casefold()
            if not _part_valid(child.name) or alias in seen:
                raise ValueError("ambiguous compiler-state path")
            seen.add(alias)
            if parent == unpacked and child.name == source_ids.RECORD:
                if (
                    not plain(child, directory=False)
                    or info.st_nlink != 1
                    or not 0 < info.st_size <= source_ids.MAX_RECORD_BYTES
                ):
                    raise ValueError("invalid compiler-state source record")
            elif plain(child, directory=True):
                pending.append(child)
            elif parent == unpacked or not plain(child, directory=False):
                raise ValueError("non-regular compiler-state path")
    # The record and all four subtrees describe one complete saved build.
    source_ids.read_record(unpacked / source_ids.RECORD)
