"""Static declarations only. A manifest never proves the installed host version."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .ecosystems.types import NormalizedPackage

_REVIEWED = frozenset({"codex", "claude", "gemini", "kimi", "opencode", "deepseek-harness"})
_ENGINE = {"claude": "claude-code", "deepseek-harness": "dsh"}
_SCHEMA = {
    "agent-plugins": re.compile(r"https://agent-plugins\.org/schemas/([0-9]+\.[0-9]+\.[0-9]+)/plugin\.schema\.json"),
    "mcp": re.compile(
        r"https://static\.modelcontextprotocol\.io/schemas/([0-9]{4}-[0-9]{2}-[0-9]{2})/server\.schema\.json"
    ),
}
# Only copy simple numeric ranges into reports. Never echo arbitrary manifest text.
_BOUND = re.compile(r"(?:>=?|<=?|=|~|\^)?(?:[0-9]{1,8}|[xX*])(?:\.(?:[0-9]{1,8}|[xX*])){0,2}")


def host_format(package: NormalizedPackage) -> dict[str, str | None] | None:
    host = package.ecosystem.value
    manifest = package.raw_manifest
    schema = manifest.get("$schema")
    pattern = _SCHEMA.get(host)
    spec = pattern.fullmatch(schema) if pattern and isinstance(schema, str) and len(schema) <= 160 else None
    if host not in _REVIEWED and (not spec or len(spec[1]) > 96):
        return None
    engines = manifest.get("engines")
    key = _ENGINE.get(host)
    value = engines.get(key) if isinstance(engines, dict) and key else None
    declared = None
    if isinstance(value, str) and 0 < len(value) <= 96 and all(_BOUND.fullmatch(v) for v in value.split(" ")):
        declared = value
    return {
        "reviewedOn": "2026-12-16" if host in _REVIEWED else None,
        "declaredHostRange": declared,
        "hostVersion": None,
        "specVersion": spec[1] if spec else None,
    }


def host_format_lines(rows: list[tuple[str, dict[str, str | None]]]) -> list[str]:
    if not rows:
        return []
    lines = ["", "## Host compatibility", "", "Static declarations only. Installed host versions were not checked.", ""]
    for host, fields in rows:
        details = [
            f"{label} {fields[key]}"
            for key, label in (
                ("reviewedOn", "format reviewed"),
                ("specVersion", "schema"),
                ("declaredHostRange", "requires"),
            )
            if fields[key]
        ]
        lines.append(f"- {host} — " + ", ".join(f"`{item}`" for item in details))
    return lines
