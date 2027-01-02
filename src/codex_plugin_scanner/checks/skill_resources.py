"""Bounded layout checks for optional Agent Skills resource directories."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from itertools import islice
from pathlib import Path
from typing import cast

from packaging.version import InvalidVersion, Version

from ..guard.mdm.runtime_request import runtime_answer
from ..models import CheckResult, Finding, IntegrationResult, Severity
from ..version import __version__

_MAX_ENTRIES = 4096
_MAX_DEPTH = 32
_DIRECTORIES = ("scripts", "references", "assets")
_FEATURE = "native-scanner-skill-resource-layout-v1"
_SCHEMA = "guard.scanner-skill-resource-layout.v1"
_ISSUES = {
    "not_directory": "must be a directory bundled with the skill",
    "directory_link": "contains a directory link that was not followed",
    "entry_limit": "exceeds the resource entry limit",
    "link_or_special": "contains a link or special file that was not inspected",
    "nesting_limit": "exceeds the resource nesting limit",
    "unavailable": "could not be inspected",
}
_SCAN_BY_FD = os.scandir in os.supports_fd and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")


def _is_link(metadata: os.stat_result) -> bool:
    return stat.S_ISLNK(metadata.st_mode) or bool(
        getattr(metadata, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )


def _verify_directory(expected: os.stat_result, actual: os.stat_result) -> None:
    if _is_link(actual) or not os.path.samestat(expected, actual) or expected.st_mtime_ns != actual.st_mtime_ns:
        raise OSError("Resource directory changed during inspection")


@contextmanager
def _directory_entries(folder: Path, expected: os.stat_result) -> Generator[Iterator[os.DirEntry[str]], None, None]:
    descriptor = None
    try:
        if _SCAN_BY_FD:
            descriptor = os.open(folder, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
            _verify_directory(expected, os.fstat(descriptor))
        else:
            _verify_directory(expected, folder.lstat())
        with os.scandir(descriptor if descriptor is not None else folder) as entries:
            yield entries
        _verify_directory(expected, folder.lstat())
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _layout_issue(folder: Path) -> str | None:
    """Inspect types only. Bound both the directory queue and enumeration work."""
    try:
        metadata = folder.lstat()
    except FileNotFoundError:
        return None
    if _is_link(metadata) or not stat.S_ISDIR(metadata.st_mode):
        return "must be a directory bundled with the skill"
    pending = [(folder, 0, metadata)]
    remaining = _MAX_ENTRIES
    while pending:
        current, depth, expected = pending.pop()
        if current.resolve(strict=True) != current:
            return "contains a directory link that was not followed"
        with _directory_entries(current, expected) as entries:
            batch = list(islice(entries, remaining + 1))
            if len(batch) > remaining:
                return "exceeds the resource entry limit"
            remaining -= len(batch)
            for entry in sorted(batch, key=lambda item: item.name, reverse=True):
                metadata = entry.stat(follow_symlinks=False)
                if _is_link(metadata) or not (stat.S_ISREG(metadata.st_mode) or stat.S_ISDIR(metadata.st_mode)):
                    return "contains a link or special file that was not inspected"
                if stat.S_ISDIR(metadata.st_mode):
                    if depth >= _MAX_DEPTH:
                        return "exceeds the resource nesting limit"
                    child = current / entry.name
                    # Windows DirEntry metadata can omit the directory identity.
                    pending.append((child, depth + 1, metadata if _SCAN_BY_FD else child.lstat()))
    return None


def _native_layout_available() -> bool | None:
    from ..guard.native_runtime import (
        _manifest_for_bundled_identity,
        _resolved_candidate_path,
        native_runtime_status,
    )
    from ..guard.native_runtime_absence import native_runtime_hostless

    hostless = native_runtime_hostless()
    status = native_runtime_status(deadline_monotonic=time.monotonic() + 20.0)
    if status.available and status.compatible and status.identity is not None and status.capabilities is not None:
        if status.mode == "force":
            override = os.environ.get("HOL_GUARD_NATIVE_BINARY")
            if override:
                candidate = Path(override).expanduser()
                if not candidate.is_absolute() or _resolved_candidate_path(candidate) != status.identity.path:
                    return None
        caps = status.capabilities
        if _FEATURE in caps.features:
            return True
        # Merely omitting a feature is not evidence that a current runtime
        # predates it. Require a positively identified earlier wheel.
        try:
            is_prior = Version(caps.runtime_version) < Version(__version__)
        except InvalidVersion:
            return None
        if is_prior:
            manifest = status.manifest
            if manifest is None:
                manifest, _ = _manifest_for_bundled_identity(
                    status.identity, expected_package_version=caps.runtime_version
                )
            if (
                manifest is not None
                and manifest.package_version == caps.runtime_version
                and manifest.source_sha == caps.build_sha
                and manifest.protocol_version == caps.protocol_version
                and manifest.rule_digest == caps.rule_digest
            ):
                return False
        return None
    if (
        not status.available
        and status.identity is None
        and status.mode != "force"
        and hostless
        and native_runtime_hostless()
    ):
        return False
    return None


def _legacy_layout_issues(skill_root: Path) -> tuple[str | None, ...]:
    issues: list[str | None] = []
    for name in _DIRECTORIES:
        try:
            issues.append(_layout_issue(skill_root / name))
        except (OSError, RuntimeError):
            issues.append(_ISSUES["unavailable"])
    return tuple(issues)


def _resource_layout_issues(skill_root: Path) -> tuple[str | None, ...]:
    unavailable = (_ISSUES["unavailable"],) * len(_DIRECTORIES)
    try:
        available = _native_layout_available()
        if available is False:
            return _legacy_layout_issues(skill_root)
        if available is None:
            return unavailable
        absolute = str(skill_root.absolute())
        encoding = "utf16le" if os.name == "nt" else "os_bytes"
        raw_path = absolute.encode("utf-16-le", "surrogatepass") if os.name == "nt" else os.fsencode(absolute)
        if len(raw_path) > 65_536:
            return unavailable
        wire = json.dumps(
            {
                "schema": _SCHEMA,
                "path_encoding": encoding,
                "path_hex": raw_path.hex(),
                "was_absolute": skill_root.is_absolute(),
            },
            ensure_ascii=True,
            separators=(",", ":"),
        )
        result = runtime_answer(
            _FEATURE,
            "scanner-skill-resource-layout",
            wire,
            deadline=time.monotonic() + 5.0,
            output_limit=4096,
            bounded_input=True,
            reject_duplicate_reply_keys=True,
        )
    except (OSError, RuntimeError, ValueError, TypeError):
        return unavailable
    if (
        result is None
        or set(result) != {"schema", "request_sha256", "directories"}
        or result["schema"] != _SCHEMA
        or result["request_sha256"] != hashlib.sha256(wire.encode("ascii")).hexdigest()
        or not isinstance(rows := result["directories"], list)
        or len(rows) != len(_DIRECTORIES)
    ):
        return unavailable
    issues: list[str | None] = []
    for name, raw in zip(_DIRECTORIES, cast(list[object], rows), strict=True):
        if not isinstance(raw, dict):
            return unavailable
        row = cast(dict[str, object], raw)
        if set(row) != {"name", "issue"} or row["name"] != name:
            return unavailable
        issue = row["issue"]
        if issue is None:
            issues.append(None)
        elif isinstance(issue, str) and issue in _ISSUES:
            issues.append(_ISSUES[issue])
        else:
            return unavailable
    return tuple(issues)


def check_skill_resources(
    skill_root: Path, analyzer_name: str, *, file_path: str = "SKILL.md"
) -> tuple[CheckResult, IntegrationResult | None]:
    findings: list[Finding] = []
    for name, issue in zip(_DIRECTORIES, _resource_layout_issues(skill_root), strict=True):
        if issue:
            findings.append(
                Finding(
                    rule_id="SKILL_RESOURCE_UNAVAILABLE",
                    category="best-practices",
                    severity=Severity.LOW,
                    title=f"Review the skill's {name} directory",
                    description=f"The {name} path {issue}.",
                    remediation="Bundle readable regular files in shallow directories and omit build output.",
                    file_path=file_path,
                )
            )
    message = (
        "Some skill resources could not be checked. Review the resource directory findings."
        if findings
        else "Checked the layout of optional skill resource directories."
    )
    check = CheckResult(
        name="Skill resource layout",
        passed=not findings,
        completed=not findings,
        points=0,
        max_points=0,
        message=message,
        findings=tuple(findings),
    )
    gap = IntegrationResult(name=analyzer_name, status="partial", message=message) if findings else None
    return check, gap
