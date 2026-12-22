"""Bounded layout checks for optional Agent Skills resource directories."""

from __future__ import annotations

import os
import stat
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from itertools import islice
from pathlib import Path

from ..models import CheckResult, Finding, IntegrationResult, Severity

_MAX_ENTRIES = 4096
_MAX_DEPTH = 32
_DIRECTORIES = ("scripts", "references", "assets")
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


def check_skill_resources(
    skill_root: Path, analyzer_name: str, *, file_path: str = "SKILL.md"
) -> tuple[CheckResult, IntegrationResult | None]:
    findings: list[Finding] = []
    for name in _DIRECTORIES:
        try:
            issue = _layout_issue(skill_root / name)
        except (OSError, RuntimeError):
            issue = "could not be inspected"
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
