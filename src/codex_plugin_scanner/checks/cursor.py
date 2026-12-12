"""Cursor manifest validation and scan coverage."""

from __future__ import annotations

from ..ecosystems.cursor import MARKETPLACE, PLUGIN
from ..ecosystems.types import NormalizedPackage
from ..models import CheckResult, Finding, Severity


def run_cursor_checks(package: NormalizedPackage) -> tuple[CheckResult, ...]:
    marketplace = package.package_kind == "marketplace"
    manifest = MARKETPLACE if marketplace else PLUGIN
    valid = not package.manifest_parse_error and package.name is not None
    manifest_check = CheckResult(
        name="Cursor manifest is readable and has a valid name",
        passed=valid,
        points=4 if valid else 0,
        max_points=4,
        message="Cursor manifest identified." if valid else "Cursor manifest could not be validated.",
        completed=not package.manifest_parse_error,
        findings=()
        if valid
        else (
            Finding(
                rule_id="CURSOR_MANIFEST_INVALID",
                severity=Severity.MEDIUM,
                category="cursor",
                title="Cursor manifest is invalid",
                description="The manifest is unreadable or lacks a valid Cursor plugin or marketplace name.",
                remediation="Use a bounded JSON manifest with the name format in the Cursor specification.",
                file_path=manifest,
            ),
        ),
    )
    complete = not package.manifest_parse_error and package.metadata.get("components_incomplete") != "true"
    remote = package.metadata.get("remote_entries_unchecked") == "true"
    if remote:
        message = "Remote marketplace entries require separate source evidence."
    elif complete:
        message = "Local declarations resolved."
    else:
        message = "Some component declarations could not be checked."
    coverage = CheckResult(
        name="Cursor package coverage",
        passed=complete,
        points=4 if complete else 0,
        max_points=4,
        completed=complete,
        message=message,
        findings=()
        if complete or not valid
        else (
            Finding(
                rule_id="CURSOR_COMPONENTS_UNCHECKED",
                severity=Severity.LOW,
                category="cursor",
                title="Cursor scan coverage is incomplete",
                description="Some declared components are unavailable, unsafe to read, or outside the scan limits.",
                remediation="Keep local components inside their plugin and scan remote entries separately.",
                file_path=manifest,
            ),
        ),
    )
    return manifest_check, coverage
