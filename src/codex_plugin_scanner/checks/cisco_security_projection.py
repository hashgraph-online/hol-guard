"""One bounded scoring projection for Cisco skill and MCP summaries."""

from __future__ import annotations

import hashlib
import json
from typing import Literal, TypedDict, cast

from ..guard.mdm.runtime_request import runtime_answer
from ..integrations.cisco_mcp_scanner import CISCO_MCP_SETUP_GUIDANCE, CiscoMcpScanSummary
from ..integrations.cisco_skill_scanner import CiscoSkillScanSummary
from ..models import SEVERITY_ORDER, CheckResult, Finding, Severity
from .manifest_native import NativeManifestValidationError

Kind = Literal["skill", "mcp"]
Summary = CiscoSkillScanSummary | CiscoMcpScanSummary
FEATURE = "native-scanner-cisco-security-v1"
COMMAND = "scanner-cisco-security"
_SCHEMA = "guard.scanner-cisco-security.v1"
_RANK = {v: k.value for k, v in SEVERITY_ORDER.items()}
_NAMES = {
    "skill": ("Cisco skill scan completed", "No elevated Cisco skill findings", "Skills analyzable"),
    "mcp": ("Cisco MCP scan completed", "No elevated Cisco MCP findings", "MCP sources analyzable"),
}


class Facts(TypedDict):
    kind: Kind
    status: str
    required: bool
    scanned: int
    skipped: int
    gaps: bool
    total: int
    ranks: list[int]


class Projection(TypedDict):
    states: list[str]
    elevated: list[int]
    severity: int | None
    completed: bool


def _facts(kind: Kind, summary: Summary, mode: str) -> Facts:
    if isinstance(summary, CiscoSkillScanSummary):
        scanned, skipped = summary.skills_scanned, len(summary.skills_skipped)
    else:
        scanned, skipped = summary.targets_scanned, int(summary.skipped_inputs)
    return {
        "kind": kind,
        "status": summary.status.value,
        "required": mode == "on",
        "scanned": scanned,
        "skipped": skipped,
        "gaps": bool(summary.analyzer_gaps),
        "total": summary.total_findings,
        "ranks": [SEVERITY_ORDER[f.severity] for f in summary.findings],
    }


def _compat(f: Facts) -> Projection:
    skill = f["kind"] == "skill"
    enabled = f["status"] == "enabled"
    completion = f["scanned"] > 0 and not f["skipped"] and not f["gaps"]
    elevated = [i for i, r in enumerate(f["ranks"]) if r >= SEVERITY_ORDER[Severity.MEDIUM]]
    severity = max((f["ranks"][i] for i in elevated), default=None)
    if enabled:
        availability = "available"
    elif f["status"] == "skipped":
        availability = "availability_na"
    elif f["required"] or (skill and f["status"] in ("failed", "timed_out")):
        availability = "availability_failed"
    else:
        availability = "availability_na"
    if not enabled and (skill or not (f["skipped"] or f["gaps"])):
        findings = "finding_na"
    elif elevated:
        findings = "elevated"
    elif not completion:
        findings = "incomplete"
    elif f["total"]:
        findings = "advisory"
    else:
        findings = "clean"
    if not enabled:
        analysis = "analysis_na"
    elif skill and f["skipped"]:
        analysis = "skipped"
    elif skill and f["gaps"]:
        analysis = "gaps"
    elif f["scanned"] > 0:
        analysis = "analyzed"
    else:
        analysis = "empty"
    return {
        "states": [availability, findings, analysis],
        "elevated": elevated,
        "severity": severity,
        "completed": completion,
    }


def _selected(facts: Facts) -> Projection:
    expected = _compat(facts)
    # No analyzer produced evidence and all three checks are non-applicable:
    # do not incur a second process just to render an unavailable/opt-out row.
    if (
        expected["states"] == ["availability_na", "finding_na", "analysis_na"]
        and not facts["ranks"]
        and not facts["skipped"]
        and not facts["gaps"]
        and not facts["total"]
    ):
        return expected
    if len(facts["ranks"]) > 2048 or any(
        not -(2**63) <= value < 2**63 for value in (facts["scanned"], facts["skipped"], facts["total"])
    ):
        return expected
    wire = json.dumps({"schema": _SCHEMA, "facts": facts}, ensure_ascii=True, separators=(",", ":"))
    selected = False
    dispatched = False

    def request() -> str:
        nonlocal selected
        selected = True
        return wire

    def mark() -> None:
        nonlocal dispatched
        dispatched = True

    try:
        reply = runtime_answer(
            FEATURE,
            COMMAND,
            request,
            output_limit=32768,
            timeout_seconds=5,
            status_timeout_seconds=5,
            on_dispatch=mark,
            bounded_input=True,
        )
    except (RecursionError, ValueError, TypeError) as error:
        raise NativeManifestValidationError("Invalid native Cisco security projection.") from error
    if reply is None and not selected and not dispatched:
        return expected
    predicted = {
        "schema": _SCHEMA,
        "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
        "projection": expected,
    }
    try:
        exact = json.dumps(reply, sort_keys=True, separators=(",", ":"), allow_nan=False) == json.dumps(
            predicted, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
    except (RecursionError, ValueError, TypeError) as error:
        raise NativeManifestValidationError("Invalid native Cisco security projection.") from error
    if not selected or not dispatched or reply is None or not exact:
        raise NativeManifestValidationError("Invalid native Cisco security projection.")
    # Use the peer's finite projection only after exact response binding.
    return cast(Projection, reply["projection"])


def skipped_checks(kind: Kind, message: str) -> tuple[CheckResult, ...]:
    return tuple(CheckResult(name, True, 0, 0, message, applicable=False) for name in _NAMES[kind])


def _availability_finding(kind: Kind, summary: Summary) -> Finding:
    if kind == "mcp":
        rule = "CISCO-MCP-SCANNER-FAILED" if summary.status.value == "failed" else "CISCO-MCP-SCANNER-UNAVAILABLE"
        return Finding(
            rule,
            Severity.LOW,
            "security",
            "Cisco MCP scanner unavailable",
            summary.message,
            CISCO_MCP_SETUP_GUIDANCE,
            source="cisco-mcp-scanner",
        )
    if summary.status.value == "timed_out":
        recovery = "Check the time limit and available resources for the full skill scan."
    elif summary.status.value == "failed":
        recovery = "Check for symbolic links and unreadable skill files, then review the analyzer error locally."
    else:
        recovery = (
            "Install the hol-guard[cisco] extra from a trusted source in the scanner environment. "
            "Check that local files do not shadow the skill_scanner package."
        )
    return Finding(
        "CISCO-SCANNER-UNAVAILABLE",
        Severity.LOW,
        "skill-security",
        "Cisco skill scanner unavailable",
        summary.message,
        f"{recovery} Rerun with --cisco-skill-scan on and verify coverage of all expected skills.",
        source="cisco-skill-scanner",
    )


def _materialize(kind: Kind, summary: Summary, f: Facts, p: Projection) -> tuple[CheckResult, ...]:
    skill = kind == "skill"
    a, b, c = p["states"]
    n1, n2, n3 = _NAMES[kind]
    if a == "available":
        availability = CheckResult(n1, True, 3, 3, summary.message)
    elif a == "availability_failed":
        availability = CheckResult(
            n1, False, 0, 3, summary.message, (_availability_finding(kind, summary),), completed=not skill
        )
    else:
        availability = CheckResult(n1, True, 0, 0, summary.message, applicable=False)
    label = "Cisco scan" if skill else "Cisco MCP scan"
    maximum = 8 if skill else 6
    if b == "finding_na":
        findings = CheckResult(
            n2, True, 0, 0, f"{label} not executed; elevated findings check not applicable.", applicable=False
        )
    elif b == "incomplete":
        message = (
            "Cisco did not complete analysis of the declared skills."
            if skill
            else "Cisco did not complete analysis of all MCP inputs."
        )
        findings = CheckResult(n2, False, 0, maximum, message, summary.findings, completed=False)
    elif b == "elevated":
        elevated = tuple(summary.findings[i] for i in p["elevated"])
        titles = ", ".join(item.title for item in elevated[:3])
        severity = _RANK.get(p["severity"] or 0, "unknown")
        findings = CheckResult(
            n2,
            False,
            0,
            maximum,
            f"Elevated Cisco{' MCP' if not skill else ''} findings detected ({severity}): {titles}",
            elevated if skill else summary.findings,
            completed=p["completed"],
        )
    elif b == "advisory":
        findings = CheckResult(
            n2, True, maximum, maximum, f"{label} found only advisory-level findings ({f['total']}).", summary.findings
        )
    else:
        findings = CheckResult(
            n2,
            True,
            maximum,
            maximum,
            "Cisco scan found no elevated skill findings." if skill else "Cisco MCP scan found no elevated findings.",
        )
    maximum = 4 if skill else 3
    if c == "analysis_na":
        analysis = CheckResult(n3, True, 0, 0, f"{label} not executed; analyzability not applicable.", applicable=False)
    elif c == "skipped":
        analysis = CheckResult(n3, False, 0, maximum, f"Cisco skipped {f['skipped']} skill(s).", completed=False)
    elif c == "gaps":
        analysis = CheckResult(
            n3,
            False,
            0,
            maximum,
            "Cisco reported incomplete analysis. Resolve the analyzer gaps and rescan.",
            completed=False,
        )
    elif c == "analyzed":
        message = (
            f"Cisco analyzed {f['scanned']} skill(s)."
            if skill
            else f"Cisco MCP scanner analyzed {f['scanned']} target(s)."
        )
        analysis = CheckResult(n3, True, maximum, maximum, message)
    else:
        analysis = CheckResult(
            n3,
            False,
            0,
            maximum,
            "Cisco scan ran but did not analyze any skills."
            if skill
            else "Cisco MCP scan ran but did not analyze any targets.",
            completed=not skill,
        )
    return availability, findings, analysis


def cisco_checks(kind: Kind, summary: Summary, mode: str, *, native: bool = True) -> tuple[CheckResult, ...]:
    facts = _facts(kind, summary, mode)
    return _materialize(kind, summary, facts, _selected(facts) if native else _compat(facts))
