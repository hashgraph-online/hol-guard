"""DeepSeek Harness ecosystem checks."""

from __future__ import annotations

from ..deepseek_harness_native import NativeDshValidationError
from ..deepseek_harness_support import dsh_runtime_scan_message, validate_dsh_package
from ..ecosystems.types import NormalizedPackage
from ..models import CheckResult, Finding, ScanResult, Severity

_DSH_CHECK_NAMES = (
    "DSH package metadata",
    "DSH bundle declaration",
    "DSH bundle paths",
    "DSH Cordis runtime entry point",
)
DSH_VALIDATION_UNAVAILABLE = "Native DeepSeek Harness validation unavailable; no validation decision was returned."


def _result(name: str, passed: bool, message: str, rule_id: str, description: str) -> CheckResult:
    findings = (
        ()
        if passed
        else (
            Finding(
                rule_id=rule_id,
                severity=Severity.MEDIUM,
                category="deepseek-harness",
                title=message,
                description=description,
                remediation="Update the native DSH declaration in package.json.",
                file_path="package.json",
            ),
        )
    )
    return CheckResult(
        name=name, passed=passed, points=5 if passed else 0, max_points=5, message=message, findings=findings
    )


def run_deepseek_harness_checks(package: NormalizedPackage) -> tuple[CheckResult, ...]:
    """Validate a native DSH package and its Cordis bundle declaration."""

    try:
        validation = validate_dsh_package(package)
    except NativeDshValidationError:
        return tuple(
            CheckResult(
                name=name,
                passed=False,
                points=0,
                max_points=5,
                message=DSH_VALIDATION_UNAVAILABLE,
                completed=False,
            )
            for name in _DSH_CHECK_NAMES
        )
    return (
        _result(
            "DSH package metadata",
            validation.metadata_ok,
            "DSH package metadata is valid"
            if validation.metadata_ok
            else "DSH package requires a name and semantic version",
            "DSH_PACKAGE_METADATA_INVALID",
            "package.json must declare a non-empty name and semantic version.",
        ),
        _result(
            "DSH bundle declaration",
            validation.bundle_ok,
            "DSH bundle declaration is valid" if validation.bundle_ok else "dsh.bundle must be a non-empty object",
            "DSH_BUNDLE_INVALID",
            "Native DSH packages must declare at least one bundle entry.",
        ),
        _result(
            "DSH bundle paths",
            validation.patch_ok,
            "DSH bundle paths are safe"
            if validation.patch_ok
            else "Each dsh.bundle.patch entry must reference a regular in-package file",
            "DSH_BUNDLE_PATH_UNSAFE",
            "The declared bundle patch is missing or escapes the package root.",
        ),
        _result(
            "DSH Cordis runtime entry point",
            validation.runtime_ok,
            dsh_runtime_scan_message(validation),
            "DSH_RUNTIME_APPLY_MISSING",
            "package.json main/exports must reference a regular in-package module exporting Cordis apply(ctx).",
        ),
    )


def dsh_validation_unavailable(result: ScanResult) -> bool:
    """An applicable DSH check without a verdict cannot pass a scan gate."""

    # Marketplace/repository summaries also carry child plugin results.
    return any(
        check.applicable and not check.completed and check.name in _DSH_CHECK_NAMES
        for category in result.categories
        for check in category.checks
    ) or any(dsh_validation_unavailable(child) for child in result.plugin_results)
