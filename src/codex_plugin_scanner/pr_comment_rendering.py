"""Markdown rendering for findings selected for GitHub pull request comments."""

from __future__ import annotations

from .markdown_support import escape_markdown_text
from .models import Finding


def render_findings_section(
    findings: tuple[Finding, ...],
    max_findings_to_render: int,
    total_findings: int,
) -> list[str]:
    lines = ["", "### Top findings"]
    if not findings:
        lines.append("- No findings.")
        return lines
    for finding in findings:
        location = 0 if finding.file_path is None else 1 + int(finding.line_number is not None)
        lines.append(render_finding_line(finding, location))
    if total_findings > max_findings_to_render:
        lines.append(f"- …and {total_findings - max_findings_to_render} more.")
    return lines


def render_finding_line(finding: Finding, location_kind: int) -> str:
    location = ""
    if location_kind:
        line_suffix = f":{finding.line_number}" if location_kind == 2 else ""
        location = f" in `{escape_markdown_text(finding.file_path)}{line_suffix}`"
    return f"- `{finding.severity.value}` {escape_markdown_text(finding.title)}{location}"
