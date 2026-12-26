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
from .checks.security import MAX_SCAN_DEPTH, MAX_SCAN_ENTRIES, run_security_checks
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

MAX_REVIEWED_SKILLS = 5_000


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
        Path(package.root_path)
        for package in result.packages
        if package.ecosystem not in {"agent-plugins", "mcp", "skill"}
    }
    if result.marketplace_file:
        roots.add(scan_root)
    skill_files, gaps, stopped = _find_skill_files(roots)
    reviews = [(path, review_skill_files(scan_root, (path,))) for path in skill_files]
    reviews.extend((path, ((), False)) for path in gaps)

    plugins = tuple(
        _add_skill_reviews(
            plugin, [review for path, review in reviews if path.is_relative_to(plugin.plugin_dir)], stopped
        )
        for plugin in result.plugin_results
    )
    reviewed = _add_skill_reviews(replace(result, plugin_results=plugins), [review for _, review in reviews], stopped)
    if plugins == result.plugin_results or result.score > min(plugin.score for plugin in result.plugin_results):
        return reviewed
    # Keep the repository score at or below its lowest plugin where the scan already did.
    score = min(reviewed.score, *(plugin.score for plugin in plugins))
    return replace(reviewed, score=score, grade=get_grade(score))


def _find_skill_files(roots: set[Path]) -> tuple[list[Path], list[Path], bool]:
    """Return skill files, folders that were not fully read, and whether a scan limit ended the search."""
    skill_files: list[Path] = []
    gaps: list[Path] = []
    seen: set[str] = set()
    entries = 0

    def record_unreadable(error: OSError) -> None:
        gaps.append(Path(error.filename))

    for root in sorted(roots):
        for current, dirs, names in os.walk(root, onerror=record_unreadable):
            if current in seen:
                dirs.clear()
                continue
            seen.add(current)
            entries += len(dirs) + len(names)
            if entries > MAX_SCAN_ENTRIES:
                return skill_files, gaps, True
            folder = Path(current)
            dirs[:] = sorted(
                name for name in dirs if name not in SECURITY_SCAN_EXCLUDED_DIRS and not os.path.islink(folder / name)
            )
            if dirs and len(folder.relative_to(root).parts) >= MAX_SCAN_DEPTH:
                dirs.clear()
                gaps.append(folder)
            # islink treats an entry it cannot inspect as not a link, so the later read records it as incomplete.
            path = folder / "SKILL.md"
            if "SKILL.md" in names and not os.path.islink(path):
                if len(skill_files) >= MAX_REVIEWED_SKILLS:
                    return skill_files, gaps, True
                skill_files.append(path)
    return skill_files, gaps, False


def _add_skill_reviews(
    result: ScanResult, reviews: list[tuple[tuple[Finding, ...], bool]], stopped: bool
) -> ScanResult:
    known = set(result.findings)
    found = dict.fromkeys(finding for skill_findings, _ in reviews for finding in skill_findings)
    findings = tuple(finding for finding in found if finding not in known)
    completed = not stopped and all(done for _, done in reviews)
    if completed and not findings:
        return result
    check = CheckResult(
        name="No risky instructions in other skills",
        passed=False,
        points=0,
        max_points=5 if findings else 0,
        message="Review the flagged skill instructions." if completed else "Some skills could not be reviewed.",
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
