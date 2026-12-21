"""Report-only bridge from scanned plugin surfaces to Guard coverage claims.

The bridge reads the checked-in Guard harness contract. It never probes a host,
installs Guard, or makes a network request. A claim in this report describes the
declared coverage contract only. It does not prove that Guard is installed or
that a live harness honored a decision.
"""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from functools import lru_cache
from importlib.resources import files
from typing import Any, NamedTuple, cast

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

_SURFACE_EVENT_NAMES = {
    "prompt": ("prompt", "userpromptsubmit"),
    "shell": ("shell", "bash", "terminal", "pretooluse", "beforeshellexecution"),
    "mcp_tool": ("mcp", "pretooluse", "beforemcpexecution", "aftermcpexecution"),
    "file_read": ("read", "pretooluse", "beforereadfile"),
    "file_write": ("write", "edit", "patch", "pretooluse"),
    "tool_result": ("posttooluse", "after"),
}

_DISPLAY_NAMES = {
    "claude-code": "Claude Code",
    "codex": "Codex",
    "gemini": "Gemini CLI",
    "kimi": "Kimi Code",
    "opencode": "OpenCode",
}


@lru_cache(maxsize=1)
def _harness_contracts() -> dict[str, dict[str, Any]]:
    """Load the local contract without invoking the native runtime."""

    try:
        contract_path = files("codex_plugin_scanner.guard.contracts").joinpath("harness-protection-contracts.v1.json")
        payload = json.loads(contract_path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, TypeError, json.JSONDecodeError):
        return {}
    contracts = payload.get("contracts") if isinstance(payload, dict) else None
    if not isinstance(contracts, list):
        return {}
    return {
        str(contract["harness"]): contract
        for contract in contracts
        if isinstance(contract, dict) and isinstance(contract.get("harness"), str)
    }


def _detected_surfaces_by_ecosystem(packages: tuple[PackageSummary, ...]) -> dict[str, tuple[str, ...]]:
    surfaces_by_ecosystem: dict[str, set[str]] = {}
    for package in packages:
        surfaces = surfaces_by_ecosystem.setdefault(package.ecosystem, set())
        surfaces.update(
            _COMPONENT_SURFACES[component] for component in package.components if component in _COMPONENT_SURFACES
        )
    return {ecosystem: tuple(sorted(surfaces)) for ecosystem, surfaces in surfaces_by_ecosystem.items()}


def _event_matches_surface(event: dict[str, Any], surface: str) -> bool:
    event_name = str(event.get("event", "")).lower()
    tools = tuple(str(tool).lower() for tool in event.get("tools", ()) if isinstance(tool, str))
    tokens = _SURFACE_EVENT_NAMES[surface]
    if any(token in event_name for token in tokens if token != "pretooluse"):
        return True
    if any(any(token in tool for token in tokens) for tool in tools):
        return True
    return event_name == "pretooluse" and not tools and "pretooluse" in tokens


def _claim_rows(contract: dict[str, Any], surface: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for event in contract.get("capability_events", ()):
        if not isinstance(event, dict) or not _event_matches_surface(event, surface):
            continue
        claim = event.get("claim")
        state = claim.get("state") if isinstance(claim, dict) else None
        rows.append(
            {
                "event": str(event.get("event", "unknown")),
                "mode": str(event.get("mode", "unknown")),
                "state": str(state or "unknown"),
                "actions": sorted(
                    str(action) for action in event.get("declared_actions", ()) if isinstance(action, str)
                ),
            }
        )
    unique: dict[tuple[str, str, str, tuple[str, ...]], dict[str, Any]] = {}
    for row in rows:
        key = (row["event"], row["mode"], row["state"], tuple(row["actions"]))
        unique[key] = row
    return list(unique.values())


def _status(rows: list[dict[str, Any]]) -> str:
    states = {row["state"] for row in rows}
    if "configured" in states:
        return "configured"
    if "observe_only" in states:
        return "observe_only"
    if "unsupported" in states:
        return "unsupported"
    return "unknown"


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


def _legacy_projection(selections: list[_Selection]) -> list[_Coverage]:
    contracts = _harness_contracts()
    rows: list[_Coverage] = []
    for harness, surfaces in selections:
        contract = contracts.get(harness, {})
        contract_surfaces = {str(surface) for surface in contract.get("event_surfaces", ())}
        coverage: _Coverage = []
        for surface in surfaces:
            if surface in contract_surfaces:
                claims = _claim_rows(contract, surface)
                coverage.append({"surface": surface, "status": _status(claims), "claims": claims})
        rows.append(coverage)
    return rows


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


def build_guard_coverage_presentation(result: ScanResult) -> CoveragePresentation | None:
    """Produce all three public forms, only falling back before native selection."""
    from .guard.mdm.runtime_request import runtime_answer

    ecosystems = _detected_surfaces_by_ecosystem(result.packages)
    detected = sorted({surface for surfaces in ecosystems.values() for surface in surfaces})
    if not detected:
        return None
    selections = [
        (harness, surfaces)
        for ecosystem in result.ecosystems
        if (harness := _ECOSYSTEM_HARNESSES.get(ecosystem)) is not None and (surfaces := ecosystems.get(ecosystem))
    ]
    hostless = any(ecosystems.get(name) for name in _HOST_AGNOSTIC_ECOSYSTEMS)
    if not selections and not hostless:
        return None
    selected = False

    def mask(surfaces: Sequence[str]) -> int:
        return sum(1 << _NATIVE_SURFACES.index(surface) for surface in surfaces)

    def request() -> dict[str, object] | None:
        nonlocal selected
        selected = True
        if len(selections) > 64:
            return None
        return {
            "schema": _REPORT_SCHEMA,
            "harnesses": [
                {"harness": _NATIVE_HARNESSES.index(harness), "mask": mask(surfaces)}
                for harness, surfaces in selections
            ],
            "detected": mask(detected),
            "hostless": hostless,
        }

    try:
        reply = runtime_answer(
            _REPORT_FEATURE,
            "scanner-guard-coverage-report",
            request,
            output_limit=512 * 1024,
            deadline=time.monotonic() + 5.0,
            bounded_input=True,
        )
    except (OSError, ValueError, RuntimeError, TypeError):
        return None
    if not selected and reply is None:
        bridge = _build_guard_coverage_bridge_compat(result)
        if bridge is None:
            return None
        return CoveragePresentation(bridge, guard_coverage_markdown_lines(bridge), guard_coverage_text_lines(bridge))
    if reply is None or set(reply) != {"schema", "report"} or reply["schema"] != _REPORT_SCHEMA:
        return None
    report = reply["report"]
    if not isinstance(report, dict) or set(report) != {"bridge", "markdown", "text"}:
        return None
    bridge, markdown, text = (report[key] for key in ("bridge", "markdown", "text"))
    if not isinstance(bridge, dict) or set(bridge) != {
        "schemaVersion",
        "detectedSurfaces",
        "harnesses",
        "boundary",
        "coverageUrl",
        "installUrl",
    }:
        return None
    if (
        bridge["schemaVersion"] != GUARD_COVERAGE_BRIDGE_SCHEMA
        or bridge["detectedSurfaces"] != detected
        or bridge["coverageUrl"] != GUARD_CLAIMS_URL
        or bridge["installUrl"] != GUARD_INSTALL_URL
        or bridge["boundary"] != _coverage_boundary(hostless)
    ):
        return None
    rows = bridge["harnesses"]
    if not isinstance(rows, list) or len(rows) > len(selections) or (not rows and not hostless):
        return None
    ordered_rows: list[dict[str, object]] = []
    remaining = iter(selections)
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
            "harness",
            "displayName",
            "coverage",
            "coverageUrl",
            "installUrl",
        }:
            return None
        match = next(((name, surfaces) for name, surfaces in remaining if name == row["harness"]), None)
        if match is None:
            return None
        name, surfaces = match
        coverage = _checked_rows(row["coverage"], surfaces)
        if (
            row["displayName"] != _DISPLAY_NAMES[name]
            or row["coverageUrl"] != GUARD_CLAIMS_URL
            or row["installUrl"] != GUARD_INSTALL_URL
            or not coverage
        ):
            return None
        ordered_rows.append(
            {
                "harness": row["harness"],
                "displayName": row["displayName"],
                "coverage": coverage,
                "coverageUrl": row["coverageUrl"],
                "installUrl": row["installUrl"],
            }
        )
    if any(
        not isinstance(lines, list)
        or not lines
        or len(lines) > 512
        or any(not isinstance(line, str) or len(line) > 2048 or "\n" in line or "\r" in line for line in lines)
        for lines in (markdown, text)
    ):
        return None
    # The public JSON CLI has a stable field order, while the native JSON map
    # may order its keys differently. Keep the validated native values.
    ordered_bridge: dict[str, object] = {
        "schemaVersion": bridge["schemaVersion"],
        "detectedSurfaces": bridge["detectedSurfaces"],
        "harnesses": ordered_rows,
        "boundary": bridge["boundary"],
        "coverageUrl": bridge["coverageUrl"],
        "installUrl": bridge["installUrl"],
    }
    return CoveragePresentation(ordered_bridge, markdown, text)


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
