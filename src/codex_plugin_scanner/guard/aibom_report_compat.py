"""Presentation for compatible pre-projection runtimes and the legacy inventory export."""

from __future__ import annotations

import html
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .inventory_contract import GuardAgentInventorySnapshot


def aggregate_redaction_report(
    snapshots: tuple[GuardAgentInventorySnapshot, ...],
) -> dict[str, object]:
    """Combine per-snapshot redaction counts without exposing redacted values."""
    redacted_fields: set[str] = set()
    raw_secrets = False
    symlink_items = 0
    for snapshot in snapshots:
        report = snapshot.redaction_report
        if report.get("rawSecretsIncluded") is True:
            raw_secrets = True
        fields = report.get("redactedFields")
        if isinstance(fields, (list, tuple)):
            redacted_fields.update(str(field) for field in fields)
        for item in snapshot.items:
            source_of_truth = item.metadata.get("sourceOfTruth")
            source_links = item.metadata.get("sourceLinks")
            if isinstance(source_of_truth, dict) or (isinstance(source_links, list) and source_links):
                symlink_items += 1
    return {
        "rawValuesIncluded": raw_secrets,
        "redactedFields": sorted(redacted_fields),
        "symlinkItems": symlink_items,
        "snapshots": len(snapshots),
    }


def _markdown_table_cell(value: object) -> str:
    """Keep untrusted text literal and confined to one Markdown table cell."""
    text = html.escape(" ".join(str(value).splitlines()), quote=False)
    return re.sub(r"([\\|`*_\[\]()!~])", r"\\\1", text)


def render_markdown(payload: dict[str, object]) -> str:
    """Render the redacted inventory report as human-readable Markdown."""
    layer_summary = payload.get("layer_summary")
    trust_summary = payload.get("trust_summary")
    lines = [
        "# HOL Guard AIBOM",
        "",
        "## Layer summary",
        "",
    ]
    if isinstance(layer_summary, dict):
        lines.extend(
            [
                f"- Instructions: {layer_summary.get('instructions', 0)}",
                f"- Skills: {layer_summary.get('skills', 0)}",
                f"- MCP: {layer_summary.get('mcp', 0)}",
                f"- Plugins: {layer_summary.get('plugins', 0)}",
                f"- Policies: {layer_summary.get('policies', 0)}",
                f"- Findings: {layer_summary.get('findings', 0)}",
                f"- Trust: {layer_summary.get('trust', 0)}",
                f"- Sources: {layer_summary.get('sources', 0)}",
                f"- Drift: {layer_summary.get('driftCount', 0)}",
                "",
            ]
        )
    lines.extend(
        [
            "## Artifacts",
            "",
            "| Artifact | Harness | Type | Scope | Verdict | Present |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    artifacts = payload.get("artifacts")
    if isinstance(artifacts, list):
        for item in artifacts:
            if not isinstance(item, dict):
                continue
            cells = [
                _markdown_table_cell(item.get(field, ""))
                for field in ("artifact_name", "harness", "artifact_type", "source_scope", "trust_verdict")
            ]
            cells.append("yes" if item.get("present") else "no")
            lines.append("| " + " | ".join(cells) + " |")
    if isinstance(trust_summary, dict):
        lines.extend(
            [
                "",
                "## Trust coverage",
                "",
                f"- Covered: {trust_summary.get('covered', 0)} / {trust_summary.get('eligible', 0)}",
                f"- Coverage: {trust_summary.get('coverage_percent', 0)}%",
                "",
            ]
        )
    return "\n".join(lines) + "\n"
