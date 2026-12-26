"""Shared helpers for scanner profiles."""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from .checks.best_practices import (
    check_no_env_files,
    check_readme,
    check_skill_frontmatter,
    check_skills_directory,
)
from .checks.code_quality import run_code_quality_checks
from .checks.mcp_security import resolve_mcp_security_context, run_mcp_security_checks
from .checks.operational_security import run_operational_security_checks
from .checks.security import run_security_checks
from .checks.skill_security import review_skill_files
from .dependency_declarations import dependency_evidence
from .models import (
    CategoryResult,
    CheckResult,
    Finding,
    PackageSummary,
    ScanOptions,
    ScanResult,
    build_severity_counts,
    get_grade,
)
from .path_support import SECURITY_SCAN_EXCLUDED_DIRS
from .scanner_integration_projection import (
    build_integration_results as build_integration_results,
)
from .scanner_integration_projection import (
    build_mcp_integration_results as build_mcp_integration_results,
)
from .scanner_integration_projection import (
    build_skill_integration_results as build_skill_integration_results,
)


def collect_repository_findings(categories: Iterable[CategoryResult]) -> tuple[Finding, ...]:
    """Count identical findings with the same repository-relative path once."""
    findings: list[Finding] = []
    seen: set[Finding] = set()
    for category in categories:
        for check in category.checks:
            for finding in check.findings:
                if finding.file_path:
                    if finding in seen:
                        continue
                    seen.add(finding)
                findings.append(finding)
    return tuple(findings)


def score_categories(categories: tuple[CategoryResult, ...]) -> int:
    earned_points = sum(check.points for category in categories for check in category.checks)
    max_points = sum(check.max_points for category in categories for check in category.checks)
    return 100 if max_points == 0 else round((earned_points / max_points) * 100)


def review_remaining_skills(scan_root: Path, result: ScanResult) -> ScanResult:
    """Add findings for skills in a plugin or marketplace folder that no package check reported."""
    roots = {
        package.root_path for package in result.packages if package.ecosystem not in {"agent-plugins", "mcp", "skill"}
    }
    if result.marketplace_file:
        roots.add(str(scan_root))
    plugins = tuple(_review_skill_roots(scan_root, {plugin.plugin_dir}, plugin) for plugin in result.plugin_results)
    reviewed = _review_skill_roots(scan_root, roots, replace(result, plugin_results=plugins))
    if plugins == result.plugin_results or result.score > min(plugin.score for plugin in result.plugin_results):
        return reviewed
    # Keep the repository score at or below its lowest plugin where the scan already did.
    score = min(reviewed.score, *(plugin.score for plugin in plugins))
    return replace(reviewed, score=score, grade=get_grade(score))


def _review_skill_roots(scan_root: Path, roots: set[str], result: ScanResult) -> ScanResult:
    unreadable: list[OSError] = []
    skill_files: set[Path] = set()
    for root in roots:
        for current, dirs, names in os.walk(root, onerror=unreadable.append):
            dirs[:] = [name for name in dirs if name not in SECURITY_SCAN_EXCLUDED_DIRS]
            path = Path(current, "SKILL.md")
            if "SKILL.md" in names and not path.is_symlink():
                skill_files.add(path)
    findings, completed = review_skill_files(scan_root, tuple(sorted(skill_files)))
    findings = tuple(finding for finding in findings if finding not in result.findings)
    completed = completed and not unreadable
    if completed and not findings:
        return result
    check = CheckResult(
        name="No risky instructions in other skills",
        passed=False,
        points=0,
        max_points=5 if findings else 0,
        message="Review the flagged skill instructions." if completed else "Some skills could not be read safely.",
        findings=findings,
        completed=completed,
    )
    categories = (*result.categories, CategoryResult(name="Other Skills", checks=(check,)))
    score = min(result.score, score_categories(categories))
    findings = (*result.findings, *findings)
    return replace(
        result,
        score=score,
        grade=get_grade(score),
        categories=categories,
        findings=findings,
        severity_counts=build_severity_counts(findings),
    )


def _run_generic_best_practice_checks(target_dir: Path) -> tuple[CheckResult, ...]:
    return (
        check_readme(target_dir),
        check_skills_directory(target_dir),
        check_skill_frontmatter(target_dir),
        check_no_env_files(target_dir),
    )


def scan_generic_target(target_dir: Path, options: ScanOptions) -> ScanResult:
    mcp_security_context = resolve_mcp_security_context(target_dir, options)
    categories = (
        CategoryResult(
            name="Security",
            checks=run_security_checks(target_dir)
            + run_mcp_security_checks(
                target_dir,
                options,
                mcp_security_context,
            ),
        ),
        CategoryResult(
            name="Operational Security",
            checks=run_operational_security_checks(target_dir),
        ),
        CategoryResult(
            name="Best Practices",
            checks=_run_generic_best_practice_checks(target_dir),
        ),
        CategoryResult(
            name="Code Quality",
            checks=run_code_quality_checks(target_dir),
        ),
    )
    findings = tuple(finding for category in categories for check in category.checks for finding in check.findings)
    score = score_categories(categories)
    dependencies, dependencies_incomplete, sources = dependency_evidence(target_dir)
    return ScanResult(
        score=score,
        grade=get_grade(score),
        categories=categories,
        timestamp=datetime.now(timezone.utc).isoformat(),
        plugin_dir=str(target_dir),
        findings=findings,
        severity_counts=build_severity_counts(findings),
        integrations=build_mcp_integration_results(mcp_security_context),
        scope="repository",
        ecosystems=("generic",),
        packages=(
            PackageSummary(
                ecosystem="generic",
                package_kind="standalone-repository",
                root_path=str(target_dir),
                dependencies=dependencies,
                dependencies_incomplete=dependencies_incomplete,
                dependency_sources=sources,
            ),
        ),
    )
