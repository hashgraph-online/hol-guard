"""Markdown presentation for GitHub pull request scan results."""

from __future__ import annotations

from .markdown_support import escape_markdown_text
from .models import Finding, ScanResult


def _text(value: str, limit: int = 220) -> str:
    text = " ".join(value.split())
    if len(text) > limit:
        text = text[:limit].rstrip() + "…"
    return escape_markdown_text(text).replace("@", "&#64;")


def _location(finding: Finding) -> str:
    if not finding.file_path:
        return "Repository"
    line = f":{finding.line_number}" if finding.line_number is not None else ""
    path = " ".join(finding.file_path.split())
    if len(path) > 160:
        path = "…" + path[-159:]
    if "`" in path or "|" in path:
        return _text(path + line)
    return f"`{path}{line}`"


def render_overview(
    result: ScanResult,
    *,
    passed: bool,
    requirements: tuple[str, ...],
    minimum_score: int,
    severity: str,
    coverage: int,
    first: Finding | None,
) -> list[str]:
    count = len(result.findings)
    status = "✅ Scan passed" if passed else "❌ Scan failed"
    if passed and (count or coverage < 100):
        status = "⚠️ Scan passed with findings" if count else "⚠️ Scan passed with limited coverage"
    if not passed:
        guidance = (
            " ".join(_text(reason) for reason in requirements)
            or "The selected policy failed. Review the workflow summary."
        )
    elif count:
        threshold = f"The minimum score is {minimum_score}." if minimum_score else "No minimum score is set."
        guidance = f"{threshold} The current policy allows these findings."
    elif coverage < 100:
        guidance = "No findings in the checks that ran. Check coverage is limited."
    else:
        guidance = "No findings. No changes required by this policy."
    lines = [
        f"## {status} · HOL Guard",
        "",
        guidance,
        "",
        "| Score | Findings | Max severity | Coverage |",
        "| --- | ---: | --- | ---: |",
        f"| **{result.score}/100** ({result.grade}) | **{count}** | {severity.capitalize()} | {coverage}% |",
    ]
    if first:
        lines.extend(["", f"**Review first** · {_text(first.title)} · {_location(first)}"])
        if first.remediation:
            lines.extend(["", _text(first.remediation, 360)])
    return lines


def render_findings_section(findings: tuple[Finding, ...], total: int, *, detailed: bool) -> list[str]:
    if not findings:
        return []
    shown = len(findings)
    label = "Finding" if total == 1 else "Findings"
    if shown < total:
        label = f"Top {shown} of {total} findings"
    lines = [
        "",
        "<details>",
        f"<summary>📍 {label} by location</summary>",
        "",
        "| Severity | Finding | Location |",
        "| --- | --- | --- |",
    ]
    for finding in findings:
        title = _text(finding.title, 120)
        if detailed:
            title += f" ({_text(finding.rule_id, 64)})"
            if finding.remediation:
                title += f"<br>{_text(finding.remediation)}"
        lines.append(f"| {finding.severity.value.capitalize()} | {title} | {_location(finding)} |")
    if shown < total:
        lines.extend(["", f"{total - shown} more in the scan results."])
    return [*lines, "", "</details>"]


def render_breakdown(result: ScanResult) -> list[str]:
    lines = []
    total = maximum = 0
    for category in result.categories:
        checks = category.checks
        earned = sum(c.points for c in checks)
        available = sum(c.max_points for c in checks)
        if not earned and not available and not any(c.applicable for c in checks):
            continue
        total += earned
        maximum += available
        incomplete = sum(c.applicable and not c.completed for c in checks)
        status = f"{incomplete} incomplete" if incomplete else "Complete"
        icon = "✅" if earned == available and not incomplete else "⚠️"
        points_label = f"{earned}/{available}" if available else "Unscored"
        lines.append(f"| {icon} {_text(category.name, 80)} | {points_label} | {status} |")
    points = f" · {total}/{maximum} points" if maximum else ""
    header = ["<details>", f"<summary>📊 Score breakdown{points}</summary>", ""]
    if lines:
        header.extend(["| Category | Points | Checks |", "| --- | ---: | --- |", *lines, ""])
    return header
