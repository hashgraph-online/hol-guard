"""Validate the complete native coverage projection and preserve hostless-only setup guidance."""

# The bridge is the public facade and owns the compatibility helpers.
# pyright: reportPrivateUsage=false

from __future__ import annotations

import time
from collections.abc import Sequence

from . import guard_coverage_bridge as bridge_api
from .models import ScanResult


def build_presentation(result: ScanResult) -> bridge_api.CoveragePresentation | None:
    """Produce all three public forms, only falling back before native selection."""
    from .guard.mdm.runtime_request import runtime_answer

    ecosystems = bridge_api._detected_surfaces_by_ecosystem(result.packages)
    detected = sorted({surface for surfaces in ecosystems.values() for surface in surfaces})
    if not detected:
        return None
    selections = [
        (harness, surfaces)
        for ecosystem in result.ecosystems
        if (harness := bridge_api._ECOSYSTEM_HARNESSES.get(ecosystem)) is not None
        and (surfaces := ecosystems.get(ecosystem))
    ]
    hostless = any(ecosystems.get(name) for name in bridge_api._HOST_AGNOSTIC_ECOSYSTEMS)
    hostless_only = (
        hostless
        and not selections
        and all(name not in bridge_api._ECOSYSTEM_HARNESSES for name, surfaces in ecosystems.items() if surfaces)
    )
    if not selections and not hostless:
        return None
    selected = False

    def mask(surfaces: Sequence[str]) -> int:
        return sum(1 << bridge_api._NATIVE_SURFACES.index(surface) for surface in surfaces)

    def request() -> dict[str, object] | None:
        nonlocal selected
        selected = True
        if len(selections) > 64:
            return None
        return {
            "schema": bridge_api._REPORT_SCHEMA,
            "harnesses": [
                {"harness": bridge_api._NATIVE_HARNESSES.index(harness), "mask": mask(surfaces)}
                for harness, surfaces in selections
            ],
            "detected": mask(detected),
            "hostless": hostless,
        }

    try:
        reply = runtime_answer(
            bridge_api._REPORT_FEATURE,
            "scanner-guard-coverage-report",
            request,
            output_limit=512 * 1024,
            deadline=time.monotonic() + 5.0,
            bounded_input=True,
        )
    except (OSError, ValueError, RuntimeError, TypeError):
        return _static_presentation(detected, hostless, unavailable=not hostless_only)
    if not selected and reply is None:
        bridge = bridge_api._build_guard_coverage_bridge_compat(result)
        if bridge is None:
            return None
        return bridge_api.CoveragePresentation(
            bridge, bridge_api.guard_coverage_markdown_lines(bridge), bridge_api.guard_coverage_text_lines(bridge)
        )
    # A complete, bound null answer is an ordinary no-claims result. Unlike
    # a refusal or malformed reply it does not mean projection was unavailable.
    if not hostless and reply == {"schema": bridge_api._REPORT_SCHEMA, "report": None}:
        return None
    presentation = _validated_report(reply, detected, selections, hostless)
    if presentation is None:
        return _static_presentation(detected, hostless, unavailable=not hostless_only)
    return presentation


_UNAVAILABLE = "Guard coverage for the detected host(s) is unavailable; no host-coverage claims were returned."


def _static_presentation(detected: list[str], hostless: bool, *, unavailable: bool) -> bridge_api.CoveragePresentation:
    # Purely portable packages need only static setup guidance. On a selected
    # host projection failure preserve that context but never invent a claim.
    boundary = bridge_api._coverage_boundary(hostless)
    if unavailable:
        boundary = f"{_UNAVAILABLE} {boundary}"
    bridge: dict[str, object] = {
        "schemaVersion": bridge_api.GUARD_COVERAGE_BRIDGE_SCHEMA,
        "detectedSurfaces": detected,
        "harnesses": [],
        "boundary": boundary,
        "coverageUrl": bridge_api.GUARD_CLAIMS_URL,
        "installUrl": bridge_api.GUARD_INSTALL_URL,
    }
    return bridge_api.CoveragePresentation(
        bridge, bridge_api.guard_coverage_markdown_lines(bridge), bridge_api.guard_coverage_text_lines(bridge)
    )


def _validated_report(
    reply: dict[str, object] | None,
    detected: list[str],
    selections: list[bridge_api._Selection],
    hostless: bool,
) -> bridge_api.CoveragePresentation | None:
    if reply is None or set(reply) != {"schema", "report"} or reply["schema"] != bridge_api._REPORT_SCHEMA:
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
        bridge["schemaVersion"] != bridge_api.GUARD_COVERAGE_BRIDGE_SCHEMA
        or bridge["detectedSurfaces"] != detected
        or bridge["coverageUrl"] != bridge_api.GUARD_CLAIMS_URL
        or bridge["installUrl"] != bridge_api.GUARD_INSTALL_URL
        or bridge["boundary"] != bridge_api._coverage_boundary(hostless)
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
        coverage = bridge_api._checked_rows(row["coverage"], surfaces)
        if (
            row["displayName"] != bridge_api._DISPLAY_NAMES[name]
            or row["coverageUrl"] != bridge_api.GUARD_CLAIMS_URL
            or row["installUrl"] != bridge_api.GUARD_INSTALL_URL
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
    # Keep the native lines only when they describe exactly the validated
    # claims. A well-shaped but contradictory selected reply is unavailable,
    # not an invitation to construct host claims from the compatibility path.
    if markdown != bridge_api.guard_coverage_markdown_lines(ordered_bridge) or (
        text != bridge_api.guard_coverage_text_lines(ordered_bridge)
    ):
        return None
    return bridge_api.CoveragePresentation(ordered_bridge, markdown, text)
