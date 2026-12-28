"""Render the native workspace checks separately from the plugin score."""

from __future__ import annotations

import json
from pathlib import Path

from .guard.native_workspace_snapshot import WorkspaceSnapshotError, workspace_snapshot


def with_workspace_report(root: Path, kind: str, output: str) -> str:
    try:
        snapshot = workspace_snapshot(
            root, skills=True, hooks=True, plugins=True, workflows=True, editor_tasks=True, instructions=True
        )
    except WorkspaceSnapshotError:
        coverage = "unavailable"
        sections = ()
    else:
        coverage = snapshot.coverage
        sections = (
            snapshot.skills,
            snapshot.hooks,
            snapshot.plugins,
            snapshot.workflows,
            snapshot.editor_tasks,
            snapshot.instructions,
        )
    findings: list[dict[str, str]] = []
    for section in sections:
        if not section or section.get("status") != "complete":
            coverage = "partial"
        rows = section.get("findings") if section else None
        if not isinstance(rows, list):
            coverage = "partial"
            continue
        for row in rows:
            keys = ("rule_id", "path", "title")
            if isinstance(row, dict) and all(isinstance(row.get(key), str) for key in keys):
                findings.append({key: row[key] for key in keys})
            else:
                coverage = "partial"
    report = {"coverage": coverage, "findings": findings}
    if kind in ("json", "sarif"):
        document = json.loads(output)
        target = document if kind == "json" else document["runs"][0].setdefault("properties", {})
        target["workspace"] = report
        return json.dumps(document, indent=2, ensure_ascii=True)
    if not findings and coverage == "complete":
        return output
    lines = [output, "", f"Workspace checks ({coverage})", ""]
    for row in findings:
        path = json.dumps(row["path"]).replace(chr(96), r"\u0060")
        item = f"{row['rule_id']} {path} {row['title']}"
        lines.append(f"    {item}" if kind == "markdown" else item)
    return "\n".join(lines)
