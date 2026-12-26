"""Skill security checks powered by Cisco skill-scanner."""

from __future__ import annotations

import os
import re
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path

from ..ecosystems.base import iter_safe_recursive_files
from ..integrations.cisco_skill_scanner import (
    CiscoIntegrationStatus,
    CiscoSkillScanSummary,
    _build_unavailable_summary,
    run_cisco_skill_scan,
)
from ..models import SEVERITY_ORDER, CheckResult, Finding, ScanOptions, Severity, max_severity
from ..path_support import (
    is_safe_relative_path,
    iter_safe_matching_files,
    path_entry_exists,
    read_text_file_within_root,
    resolves_within_root,
)
from ..skill_frontmatter import resolve_skill_files
from .manifest import load_manifest
from .manifest_support import codex_skill_path
from .skill_command_urls import CommandUrlPattern
from .skill_curl_context import read_only_curl_spans
from .skill_disclosure import review_skill_prose
from .skill_linked_documents import linked_disclosures


@dataclass(frozen=True, slots=True)
class SkillSecurityContext:
    summary: CiscoSkillScanSummary | None
    skills_dir: Path | None = None
    skip_message: str | None = None


_CURL_URL_PATTERN = CommandUrlPattern(re.compile(r"curl\s+", re.IGNORECASE))
_RISKY_SKILL_PATTERNS: tuple[tuple[re.Pattern[str] | CommandUrlPattern, str], ...] = (
    (re.compile(r"cat\s+\.env", re.IGNORECASE), "reads the local .env file"),
    (_CURL_URL_PATTERN, "uses curl with uploads, shell composition, or arguments requiring review"),
    (CommandUrlPattern(re.compile(r"wget\s+", re.IGNORECASE)), "downloads or sends data over the network"),
    (re.compile(r"\b(?:bash|sh)\s+-lc\b", re.IGNORECASE), "runs through a shell wrapper"),
    (re.compile(r"(?:~\/\.ssh|id_rsa|authorized_keys)", re.IGNORECASE), "references sensitive SSH material"),
)


def _not_applicable_results(message: str) -> tuple[CheckResult, ...]:
    return (
        CheckResult(
            name="Cisco skill scan completed",
            passed=True,
            points=0,
            max_points=0,
            message=message,
            applicable=False,
        ),
        CheckResult(
            name="No elevated Cisco skill findings",
            passed=True,
            points=0,
            max_points=0,
            message=message,
            applicable=False,
        ),
        CheckResult(
            name="Skills analyzable",
            passed=True,
            points=0,
            max_points=0,
            message=message,
            applicable=False,
        ),
    )


def _elevated_findings(findings: tuple[Finding, ...]) -> tuple[Finding, ...]:
    return tuple(finding for finding in findings if SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[Severity.MEDIUM])


def _availability_check(summary: CiscoSkillScanSummary, mode: str) -> CheckResult:
    if summary.status == CiscoIntegrationStatus.ENABLED:
        return CheckResult(
            name="Cisco skill scan completed",
            passed=True,
            points=3,
            max_points=3,
            message=summary.message,
        )

    if summary.status == CiscoIntegrationStatus.SKIPPED:
        return CheckResult(
            name="Cisco skill scan completed",
            passed=True,
            points=0,
            max_points=0,
            message=summary.message,
            applicable=False,
        )

    findings = ()
    # An optional analyzer may be absent, but a failed attempt is a coverage gap.
    if mode == "on" or summary.status in (CiscoIntegrationStatus.FAILED, CiscoIntegrationStatus.TIMED_OUT):
        if summary.status == CiscoIntegrationStatus.TIMED_OUT:
            recovery = "Check the time limit and available resources for the full skill scan."
        elif summary.status == CiscoIntegrationStatus.FAILED:
            recovery = "Check for symbolic links and unreadable skill files, then review the analyzer error locally."
        else:
            recovery = (
                "Install the hol-guard[cisco] extra from a trusted source in the scanner environment. "
                "Check that local files do not shadow the skill_scanner package."
            )
        findings = (
            Finding(
                rule_id="CISCO-SCANNER-UNAVAILABLE",
                severity=Severity.LOW,
                category="skill-security",
                title="Cisco skill scanner unavailable",
                description=summary.message,
                remediation=f"{recovery} Rerun with --cisco-skill-scan on and verify coverage of all expected skills.",
                source="cisco-skill-scanner",
            ),
        )
        return CheckResult(
            name="Cisco skill scan completed",
            passed=False,
            points=0,
            max_points=3,
            message=summary.message,
            findings=findings,
            completed=False,
        )

    return CheckResult(
        name="Cisco skill scan completed",
        passed=True,
        points=0,
        max_points=0,
        message=summary.message,
        applicable=False,
    )


def _findings_check(summary: CiscoSkillScanSummary) -> CheckResult:
    if summary.status != CiscoIntegrationStatus.ENABLED:
        return CheckResult(
            name="No elevated Cisco skill findings",
            passed=True,
            points=0,
            max_points=0,
            message="Cisco scan not executed; elevated findings check not applicable.",
            applicable=False,
        )

    elevated = _elevated_findings(summary.findings)
    completed = summary.skills_scanned > 0 and not summary.skills_skipped and not summary.analyzer_gaps
    if not completed and not elevated:
        return CheckResult(
            name="No elevated Cisco skill findings",
            passed=False,
            points=0,
            max_points=8,
            message="Cisco did not complete analysis of the declared skills.",
            findings=summary.findings,
            completed=False,
        )
    if not elevated:
        advisory_count = summary.total_findings
        if advisory_count:
            return CheckResult(
                name="No elevated Cisco skill findings",
                passed=True,
                points=8,
                max_points=8,
                message=f"Cisco scan found only advisory-level findings ({advisory_count}).",
                findings=summary.findings,
            )
        return CheckResult(
            name="No elevated Cisco skill findings",
            passed=True,
            points=8,
            max_points=8,
            message="Cisco scan found no elevated skill findings.",
        )

    severity = max_severity(elevated)
    top_titles = ", ".join(finding.title for finding in elevated[:3])
    return CheckResult(
        name="No elevated Cisco skill findings",
        passed=False,
        points=0,
        max_points=8,
        message=f"Elevated Cisco findings detected ({severity.value if severity else 'unknown'}): {top_titles}",
        findings=elevated,
        completed=completed,
    )


def _analyzability_check(summary: CiscoSkillScanSummary) -> CheckResult:
    if summary.status != CiscoIntegrationStatus.ENABLED:
        return CheckResult(
            name="Skills analyzable",
            passed=True,
            points=0,
            max_points=0,
            message="Cisco scan not executed; analyzability not applicable.",
            applicable=False,
        )

    if summary.skills_skipped:
        return CheckResult(
            name="Skills analyzable",
            passed=False,
            points=0,
            max_points=4,
            message=f"Cisco skipped {len(summary.skills_skipped)} skill(s).",
            completed=False,
        )

    if summary.analyzer_gaps:
        return CheckResult(
            name="Skills analyzable",
            passed=False,
            points=0,
            max_points=4,
            message="Cisco reported incomplete analysis. Resolve the analyzer gaps and rescan.",
            completed=False,
        )

    if summary.skills_scanned > 0:
        return CheckResult(
            name="Skills analyzable",
            passed=True,
            points=4,
            max_points=4,
            message=f"Cisco analyzed {summary.skills_scanned} skill(s).",
        )

    return CheckResult(
        name="Skills analyzable",
        passed=False,
        points=0,
        max_points=4,
        message="Cisco scan ran but did not analyze any skills.",
        completed=False,
    )


def _relative_skill_path(plugin_dir: Path, skill_path: Path) -> str:
    try:
        return Path(os.path.relpath(skill_path, plugin_dir)).as_posix()
    except ValueError:
        return skill_path.as_posix()


def _normalize_skill_instruction_content(content: str) -> str:
    """Preserve shell comments and join only physical backslash continuations."""

    normalized: list[str] = []
    for line in content.splitlines(keepends=True):
        if line.lstrip(" \t").startswith("#"):
            normalized.append(line)
        elif line.endswith("\\\r\n"):
            normalized.append(line[:-3] + " ")
        elif line.endswith("\\\n"):
            normalized.append(line[:-2] + " ")
        else:
            normalized.append(line)
    return "".join(normalized)


def _local_skill_instruction_findings(
    plugin_dir: Path, skills_dir: Path, skill_files: tuple[Path, ...] | None = None
) -> tuple[tuple[Finding, ...], bool]:
    findings: list[Finding] = []
    completed = True
    if skill_files is None:
        skill_files = iter_safe_matching_files(plugin_dir, skills_dir, "**/SKILL.md")
    for skill_path in skill_files:
        try:
            content = read_text_file_within_root(plugin_dir, skill_path)
        except (OSError, UnicodeError):
            completed = False
            continue
        relative_path = _relative_skill_path(plugin_dir, skill_path)
        linked, links_complete = linked_disclosures(skill_path, content, relative_path)
        findings.extend(linked)
        completed = completed and links_complete
        disclosure, directives, reviewed = review_skill_prose(content, relative_path)
        findings.extend(directives)
        completed = completed and reviewed
        if disclosure:
            findings.append(
                Finding(
                    rule_id="RISKY_SKILL_INSTRUCTION",
                    severity=Severity.HIGH,
                    category="skill-security",
                    title="Skill requests a secret in chat",
                    description="The skill asks for a secret in chat, where it could remain in message history.",
                    remediation="Use a local secret manager or a secure sign-in flow. Keep secret values out of chat.",
                    file_path=relative_path,
                )
            )
        # A shell comment does not continue after its trailing backslash.
        # Preserve physical comment lines so they cannot absorb executable text.
        content = _normalize_skill_instruction_content(content)
        safe_curl_spans = read_only_curl_spans(content)
        for pattern, behavior in _RISKY_SKILL_PATTERNS:
            match = None
            for candidate in pattern.finditer(content):
                if pattern is _CURL_URL_PATTERN:
                    start, end = candidate.span()
                    span_index = bisect_right(safe_curl_spans, (start, len(content))) - 1
                    if span_index >= 0 and end <= safe_curl_spans[span_index][1]:
                        continue
                match = candidate
                break
            if match is None:
                continue
            findings.append(
                Finding(
                    rule_id="RISKY_SKILL_INSTRUCTION",
                    severity=Severity.HIGH,
                    category="skill-security",
                    title="Risky local skill instruction detected",
                    description=f"The skill {behavior}.",
                    remediation=(
                        "Remove instructions that read sensitive local files, launch shell wrappers, "
                        "or send workspace data to remote endpoints."
                    ),
                    file_path=relative_path,
                )
            )
    return tuple(findings), completed


def check_other_skills(plugin_dir: Path, reviewed_dir: Path | None = None) -> tuple[CheckResult, ...]:
    """Review the skills under a plugin that no other check reads, such as those in ``.claude/skills``."""
    skill_files = tuple(
        path
        for path in iter_safe_recursive_files(plugin_dir, plugin_dir, "SKILL.md")
        if reviewed_dir is None or not path.resolve().is_relative_to(reviewed_dir.resolve())
    )
    return (_local_skill_instruction_check(plugin_dir, plugin_dir, skill_files),) if skill_files else ()


def _local_skill_instruction_check(
    plugin_dir: Path, skills_dir: Path | None, skill_files: tuple[Path, ...] | None = None
) -> CheckResult:
    if skills_dir is None:
        return CheckResult(
            name="No risky local skill instructions",
            passed=True,
            points=0,
            max_points=0,
            message="No skills directory available for local skill review.",
            applicable=False,
        )

    findings, completed = _local_skill_instruction_findings(plugin_dir, skills_dir, skill_files)
    if not completed:
        return CheckResult(
            name="No risky local skill instructions",
            passed=False,
            points=0,
            max_points=5 if findings else 0,
            message="A skill file could not be read safely or exceeded the Markdown review limits.",
            findings=findings,
            completed=False,
        )
    if not findings:
        return CheckResult(
            name="No risky local skill instructions",
            passed=True,
            points=5,
            max_points=5,
            message="No risky local skill instructions detected.",
        )

    return CheckResult(
        name="No risky local skill instructions",
        passed=False,
        points=0,
        max_points=5,
        message="Review the flagged skill instructions and their requested permissions.",
        findings=findings,
    )


def resolve_skill_security_context(
    plugin_dir: Path, options: ScanOptions | None = None, *, skills_path: str | None = None
) -> SkillSecurityContext:
    """Resolve Cisco skill scanning context for a plugin directory."""

    scan_options = options or ScanOptions()
    if skills_path is not None and not path_entry_exists(plugin_dir / skills_path):
        return SkillSecurityContext(summary=None, skip_message="No skills declared in the portable plugin.")
    manifest = load_manifest(plugin_dir) if skills_path is None else None
    if manifest is None and skills_path is None:
        standalone_skill = plugin_dir / "SKILL.md"
        try:
            standalone_safe = (
                standalone_skill.is_file()
                and not standalone_skill.is_symlink()
                and resolves_within_root(plugin_dir.resolve(), standalone_skill, require_exists=True)
            )
        except (OSError, RuntimeError):
            standalone_safe = False
        if standalone_safe:
            return SkillSecurityContext(
                skills_dir=plugin_dir,
                summary=run_cisco_skill_scan(
                    skills_dir=plugin_dir,
                    mode=scan_options.cisco_skill_scan,
                    policy_name=scan_options.cisco_policy,
                    report_root=plugin_dir,
                ),
            )
        return SkillSecurityContext(
            summary=None,
            skills_dir=None,
            skip_message="plugin.json is unavailable; skill security checks skipped.",
        )

    skills_path_value = codex_skill_path(plugin_dir, manifest.get("skills")) if manifest is not None else skills_path
    if not isinstance(skills_path_value, str) or not skills_path_value.strip():
        return SkillSecurityContext(summary=None, skills_dir=None, skip_message="No skills declared in plugin.json.")

    if not is_safe_relative_path(plugin_dir, skills_path_value) or (plugin_dir / skills_path_value).is_symlink():
        if scan_options.cisco_skill_scan != "off":
            return _unsafe_skill_context()
        return SkillSecurityContext(
            summary=None,
            skills_dir=None,
            skip_message="The skills directory is unsafe. Skill security checks skipped.",
        )

    skills_dir = (plugin_dir / skills_path_value).resolve()
    if not skills_dir.is_dir():
        return SkillSecurityContext(
            summary=None,
            skills_dir=skills_dir,
            skip_message="The skills directory is missing. See best-practice checks.",
        )
    safe_skill_files, unsafe_entries_detected = resolve_skill_files(plugin_dir, skills_dir)
    if unsafe_entries_detected:
        if scan_options.cisco_skill_scan != "off":
            return _unsafe_skill_context()
        return SkillSecurityContext(
            summary=None,
            skills_dir=None,
            skip_message="The skills directory contains paths outside the plugin root.",
        )
    if not safe_skill_files:
        return SkillSecurityContext(
            summary=None,
            skills_dir=skills_dir,
            skip_message="No safe SKILL.md files were found in the declared directory.",
        )

    return SkillSecurityContext(
        skills_dir=skills_dir,
        summary=run_cisco_skill_scan(
            skills_dir=skills_dir,
            mode=scan_options.cisco_skill_scan,
            policy_name=scan_options.cisco_policy,
            report_root=plugin_dir,
        ),
    )


def _unsafe_skill_context() -> SkillSecurityContext:
    return SkillSecurityContext(
        summary=_build_unavailable_summary(
            "Skill files must be inside the plugin without symbolic links.",
            status=CiscoIntegrationStatus.FAILED,
        )
    )


def run_skill_security_checks(
    plugin_dir: Path,
    options: ScanOptions | None = None,
    context: SkillSecurityContext | None = None,
) -> tuple[CheckResult, ...]:
    """Run Cisco-backed skill security checks when the plugin declares skills."""

    resolved_context = context or resolve_skill_security_context(plugin_dir, options)
    if resolved_context.skip_message:
        return _not_applicable_results(resolved_context.skip_message)

    summary = resolved_context.summary
    if summary is None:
        return _not_applicable_results("Cisco scan context unavailable.")

    scan_options = options or ScanOptions()
    return (
        _availability_check(summary, scan_options.cisco_skill_scan),
        _findings_check(summary),
        _analyzability_check(summary),
        _local_skill_instruction_check(plugin_dir, resolved_context.skills_dir),
    )
