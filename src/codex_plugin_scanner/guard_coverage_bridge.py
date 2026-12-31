"""Report-only bridge from scanned plugin surfaces to Guard coverage claims.

The bridge reads the checked-in Guard harness contract. It never probes a host,
installs Guard, or makes a network request. A claim in this report describes the
declared coverage contract only. It does not prove that Guard is installed or
that a live harness honored a decision.
"""

from __future__ import annotations

import hashlib
import json
import time
from copy import deepcopy
from enum import Enum
from functools import lru_cache
from importlib.resources import files
from typing import Any, NamedTuple, cast

from .guard.contracts.scanner_coverage_table_pin import TABLE_SHA256
from .models import PackageSummary, ScanResult

GUARD_COVERAGE_BRIDGE_SCHEMA = "guard-coverage-bridge.v1"
GUARD_CLAIMS_URL = "https://github.com/hashgraph-online/hol-guard/blob/main/docs/guard/harness-claims.md"
GUARD_INSTALL_URL = "https://github.com/hashgraph-online/hol-guard/blob/main/docs/guard/get-started.md"

_ECOSYSTEM_HARNESSES = {
    "codex": "codex",
    "claude": "claude-code",
    "gemini": "gemini",
    "opencode": "opencode",
    "kimi": "kimi",
}
_HOST_AGNOSTIC_ECOSYSTEMS = frozenset({"mcp", "skill", "agent-plugins"})

_COMPONENT_SURFACES = {
    "agents": "prompt",
    "commands": "prompt",
    "context_files": "prompt",
    "instructions": "prompt",
    "prompts": "prompt",
    "skills": "prompt",
    "system_prompt": "prompt",
    "bundle_patches": "shell",
    "clients": "shell",
    "plugin_modules": "shell",
    "hooks": "tool_result",
    "mcp_files": "mcp_tool",
    "mcp_servers": "mcp_tool",
}

_DISPLAY_NAMES = {
    "claude-code": "Claude Code",
    "codex": "Codex",
    "gemini": "Gemini CLI",
    "kimi": "Kimi Code",
    "opencode": "OpenCode",
}


def _detected_surfaces_by_ecosystem(packages: tuple[PackageSummary, ...]) -> dict[str, tuple[str, ...]]:
    surfaces_by_ecosystem: dict[str, set[str]] = {}
    for package in packages:
        surfaces = surfaces_by_ecosystem.setdefault(package.ecosystem, set())
        surfaces.update(
            _COMPONENT_SURFACES[component] for component in package.components if component in _COMPONENT_SURFACES
        )
    return {ecosystem: tuple(sorted(surfaces)) for ecosystem, surfaces in surfaces_by_ecosystem.items()}


_NATIVE_SCHEMA = "guard.scanner-guard-coverage.v1"
_NATIVE_FEATURE = "native-scanner-guard-coverage-v1"
_NATIVE_COMMAND = "scanner-guard-coverage"
_NATIVE_HARNESSES = ("claude-code", "codex", "gemini", "kimi", "opencode")
_NATIVE_SURFACES = ("mcp_tool", "prompt", "shell", "tool_result")
_STATUS_PRECEDENCE = ("configured", "observe_only", "unsupported")
_CLAIM_STATES = frozenset(
    {*_STATUS_PRECEDENCE, "unknown", "transport_ready", "live_block_proven", "live_allow_proven", "partial", "stale"}
)
_Selection = tuple[str, tuple[str, ...]]
_Coverage = list[dict[str, object]]


@lru_cache(maxsize=1)
def _coverage_table() -> dict[str, dict[str, dict[str, object]]]:
    """Load the native-owned static declaration projection for older/hostless scanners."""
    try:
        directory = files("codex_plugin_scanner.guard.contracts")
        raw = directory.joinpath("scanner-guard-coverage-table.v1.json").read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(raw).hexdigest() != TABLE_SHA256:
            return {}
        table = json.loads(raw)
        contract = directory.joinpath("harness-protection-contracts.v1.json").read_bytes().replace(b"\r\n", b"\n")
        if table["contract_sha256"] != hashlib.sha256(contract).hexdigest():
            return {}
    except (OSError, TypeError, UnicodeError, ValueError, KeyError):
        return {}
    if table.get("schema") != "guard.scanner-guard-coverage-table.v1":
        return {}
    result: dict[str, dict[str, dict[str, object]]] = {}
    for harness in _NATIVE_HARNESSES:
        rows = _checked_rows(table["coverage"].get(harness), _NATIVE_SURFACES)
        if rows is None:
            return {}
        result[harness] = {cast(str, row["surface"]): row for row in rows}
    return result


def _legacy_projection(selections: list[_Selection]) -> list[_Coverage]:
    table = _coverage_table()
    return [
        [deepcopy(row) for surface in surfaces if (row := table.get(harness, {}).get(surface)) is not None]
        for harness, surfaces in selections
    ]


def _checked_rows(value: object, surfaces: tuple[str, ...]) -> _Coverage | None:
    if not isinstance(value, list):
        return None
    typed_rows = cast(list[object], value)
    if len(typed_rows) > len(surfaces):
        return None
    result: _Coverage = []
    seen: list[str] = []
    for entry in typed_rows:
        if not isinstance(entry, dict):
            return None
        row = cast(dict[str, object], entry)
        if set(row) != {"surface", "status", "claims"}:
            return None
        surface, status, raw = row["surface"], row["status"], row["claims"]
        if not isinstance(surface, str) or surface not in surfaces or (seen and surface <= seen[-1]):
            return None
        if not isinstance(raw, list):
            return None
        raw_claims = cast(list[object], raw)
        if len(raw_claims) > 64:
            return None
        seen.append(surface)
        claims: list[dict[str, object]] = []
        states: set[str] = set()
        for raw_claim in raw_claims:
            if not isinstance(raw_claim, dict):
                return None
            claim = cast(dict[str, object], raw_claim)
            if set(claim) != {"event", "mode", "state", "actions"}:
                return None
            event, mode, state, actions = claim["event"], claim["mode"], claim["state"], claim["actions"]
            if not isinstance(event, str) or not isinstance(mode, str) or not isinstance(state, str):
                return None
            if not event or not mode or len(event) > 128 or len(mode) > 128 or state not in _CLAIM_STATES:
                return None
            if not isinstance(actions, list):
                return None
            action_items = cast(list[object], actions)
            if len(action_items) > 64:
                return None
            if any(not isinstance(action, str) or len(action) > 128 for action in action_items):
                return None
            if action_items != sorted(cast(list[str], action_items)):
                return None
            normalized: dict[str, object] = {"event": event, "mode": mode, "state": state, "actions": action_items}
            if normalized in claims:
                return None
            claims.append(normalized)
            states.add(state)
        if status != next((state for state in _STATUS_PRECEDENCE if state in states), "unknown"):
            return None
        result.append({"surface": surface, "status": status, "claims": claims})
    return result


def _project_coverage(selections: list[_Selection]) -> list[_Coverage] | None:
    from .guard.mdm.runtime_request import runtime_answer

    if not selections:
        return []
    selected = False

    def request() -> dict[str, object] | None:
        nonlocal selected
        selected = True
        if len(selections) > 64:
            return None
        return {
            "schema": _NATIVE_SCHEMA,
            "harnesses": [
                {
                    "harness": _NATIVE_HARNESSES.index(harness),
                    "mask": sum(1 << _NATIVE_SURFACES.index(surface) for surface in surfaces),
                }
                for harness, surfaces in selections
            ],
        }

    try:
        reply = runtime_answer(
            _NATIVE_FEATURE,
            _NATIVE_COMMAND,
            request,
            output_limit=65536,
            deadline=time.monotonic() + 5.0,
        )
    except (OSError, ValueError, RuntimeError, TypeError):
        return None
    if reply is None and not selected:
        # Old compatible runtimes and standalone scanner wheels still have this public contract.
        return _legacy_projection(selections)
    if reply is None or set(reply) != {"schema", "coverage"} or reply["schema"] != _NATIVE_SCHEMA:
        return None
    coverage = reply["coverage"]
    if not isinstance(coverage, list):
        return None
    rows_by_selection = cast(list[object], coverage)
    if len(rows_by_selection) != len(selections):
        return None
    validated: list[_Coverage] = []
    for value, (_, surfaces) in zip(rows_by_selection, selections, strict=True):
        rows = _checked_rows(value, surfaces)
        if rows is None:
            return None
        validated.append(rows)
    return validated


def _coverage_boundary(hostless: bool) -> str:
    boundary = (
        "This is a static mapping from scanned package surfaces to Guard's declared coverage. "
        "It does not prove that Guard is installed, that the host version is supported, or that a live "
        "action was blocked."
    )
    if hostless:
        boundary += (
            " For a standalone MCP server, Agent Skill, or portable plugin, "
            "check the coverage matrix for the host that loads it."
        )
    return boundary


def _build_guard_coverage_bridge_compat(result: ScanResult) -> dict[str, object] | None:
    """Build static coverage context without treating unavailable projection as a claim."""

    surfaces_by_ecosystem = _detected_surfaces_by_ecosystem(result.packages)
    if not any(surfaces_by_ecosystem.values()):
        return None
    selections = [
        (harness, surfaces)
        for ecosystem in result.ecosystems
        if (harness := _ECOSYSTEM_HARNESSES.get(ecosystem)) is not None
        and (surfaces := surfaces_by_ecosystem.get(ecosystem))
    ]
    rows = _project_coverage(selections)
    if rows is None:
        return None
    harnesses: list[dict[str, object]] = [
        {
            "harness": harness,
            "displayName": _DISPLAY_NAMES.get(harness, harness),
            "coverage": coverage,
            "coverageUrl": GUARD_CLAIMS_URL,
            "installUrl": GUARD_INSTALL_URL,
        }
        for (harness, _), coverage in zip(selections, rows, strict=True)
        if coverage
    ]

    has_host_agnostic_surfaces = any(surfaces_by_ecosystem.get(ecosystem) for ecosystem in _HOST_AGNOSTIC_ECOSYSTEMS)
    if not harnesses and not has_host_agnostic_surfaces:
        return None
    detected_surfaces = sorted({surface for values in surfaces_by_ecosystem.values() for surface in values})
    boundary = _coverage_boundary(has_host_agnostic_surfaces)
    return {
        "schemaVersion": GUARD_COVERAGE_BRIDGE_SCHEMA,
        "detectedSurfaces": detected_surfaces,
        "harnesses": harnesses,
        "boundary": boundary,
        "coverageUrl": GUARD_CLAIMS_URL,
        "installUrl": GUARD_INSTALL_URL,
    }


def guard_coverage_markdown_lines(bridge: dict[str, object]) -> list[str]:
    """Render the bridge for Markdown and the GitHub Actions summary."""

    detected_surfaces = cast(list[str], bridge["detectedSurfaces"])
    harnesses = cast(list[dict[str, Any]], bridge["harnesses"])
    lines = [
        "## Guard coverage context",
        "",
        f"Detected runtime surfaces: **{', '.join(detected_surfaces)}**",
        "",
        str(bridge["boundary"]),
        "",
    ]
    for harness in harnesses:
        lines.append(f"- **{harness['displayName']}**")
        for coverage in harness["coverage"]:
            claims = coverage["claims"]
            claim_text = (
                "; ".join(
                    f"{claim['event']} ({claim['mode']}; {', '.join(claim['actions']) or 'no actions listed'})"
                    for claim in claims
                )
                or "no matching event claim"
            )
            lines.append(f"  - `{coverage['surface']}`: **{coverage['status']}** via {claim_text}")
    lines.append(f"- [View the Guard coverage matrix]({bridge['coverageUrl']})")
    lines.append(f"- [Install Guard locally]({bridge['installUrl']})")
    return lines


def guard_coverage_text_lines(bridge: dict[str, object]) -> list[str]:
    """Render the bridge for the plain-text CLI report."""

    detected_surfaces = cast(list[str], bridge["detectedSurfaces"])
    harnesses = cast(list[dict[str, Any]], bridge["harnesses"])
    lines = [
        "Guard coverage context:",
        f"  Detected runtime surfaces: {', '.join(detected_surfaces)}",
        f"  {bridge['boundary']}",
    ]
    for harness in harnesses:
        for coverage in harness["coverage"]:
            claim_text = (
                "; ".join(
                    f"{claim['event']} ({claim['mode']}; {', '.join(claim['actions']) or 'no actions listed'})"
                    for claim in coverage["claims"]
                )
                or "no matching event claim"
            )
            lines.append(f"  - {harness['displayName']} / {coverage['surface']}: {coverage['status']} via {claim_text}")
    lines.extend(
        [
            f"  Coverage matrix: {bridge['coverageUrl']}",
            f"  Install Guard locally: {bridge['installUrl']}",
            "",
        ]
    )
    return lines


class CoveragePresentation(NamedTuple):
    bridge: dict[str, object]
    markdown: list[str]
    text: list[str]


_REPORT_SCHEMA = "guard.scanner-guard-coverage-report.v2"
_REPORT_FEATURE = "native-scanner-guard-coverage-report-v2"


class _CoverageUnset(Enum):
    VALUE = "unset"


COVERAGE_UNSET = _CoverageUnset.VALUE
CoverageInput = CoveragePresentation | None | _CoverageUnset


def build_guard_coverage_presentation(result: ScanResult) -> CoveragePresentation | None:
    """Produce all three public forms from one projection."""
    from .guard_coverage_report import build_presentation

    return build_presentation(result)


def resolve_coverage_presentation(result: ScanResult, value: CoverageInput) -> CoveragePresentation | None:
    """Distinguish a deferred projection from an explicit unavailable result."""
    return build_guard_coverage_presentation(result) if isinstance(value, _CoverageUnset) else value


def build_guard_coverage_bridge(result: ScanResult) -> dict[str, object] | None:
    presentation = build_guard_coverage_presentation(result)
    return presentation.bridge if presentation is not None else None


__all__ = [
    "GUARD_CLAIMS_URL",
    "GUARD_COVERAGE_BRIDGE_SCHEMA",
    "GUARD_INSTALL_URL",
    "CoveragePresentation",
    "build_guard_coverage_bridge",
    "build_guard_coverage_presentation",
    "guard_coverage_markdown_lines",
    "guard_coverage_text_lines",
]
