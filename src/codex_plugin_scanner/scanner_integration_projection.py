"""Compose scanner presentation from bounded native plans and local display data."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Literal, cast

from .checks.mcp_security import McpSecurityContext
from .checks.skill_security import SkillSecurityContext
from .guard.mdm.runtime_request import runtime_answer
from .integrations.cisco_mcp_scanner import CiscoMcpScanSummary
from .integrations.cisco_skill_scanner import CiscoIntegrationStatus, CiscoSkillScanSummary
from .models import IntegrationResult

_SCHEMA = "guard.scanner-integration-summary.v1"
_FEATURE = "native-scanner-integration-summary-v1"
_MAX_REPLY = 4096

_Kind = Literal["skill", "mcp"]
_Context = SkillSecurityContext | McpSecurityContext
_Summary = CiscoSkillScanSummary | CiscoMcpScanSummary


@dataclass(frozen=True, slots=True)
class _Rows:
    kind: _Kind
    context: _Context

    def request(self) -> dict[str, object]:
        if self.context.skip_message:
            absent_target = (
                self.context.skip_message.startswith("No skills declared")
                if self.kind == "skill"
                else not getattr(self.context, "target_present", True)
            )
            state: dict[str, object] = {"source": "skipped", "absent_target": absent_target}
        elif (summary := self.context.summary) is None:
            state = {"source": "absent"}
        else:
            count = summary.skills_scanned if isinstance(summary, CiscoSkillScanSummary) else summary.targets_scanned
            skipped = (
                bool(summary.skills_skipped) if isinstance(summary, CiscoSkillScanSummary) else summary.skipped_inputs
            )
            state = {
                "source": "summary",
                "status": summary.status,
                "scanned": count,
                "skipped_inputs": skipped,
                "findings": summary.total_findings,
                "analyzers": bool(summary.analyzers_used),
                "analyzer_gaps": bool(summary.analyzer_gaps),
            }
        return {"kind": self.kind, "state": state}

    @property
    def selected_summary(self) -> _Summary | None:
        return None if self.context.skip_message else self.context.summary

    def name(self, package_label: str) -> str:
        name = f"cisco-{self.kind}-scanner"
        return name if not package_label else f"{name}[{package_label}]"

    def unavailable(self, package_label: str) -> IntegrationResult:
        summary = self.selected_summary
        return IntegrationResult(
            self.name(package_label),
            CiscoIntegrationStatus.UNAVAILABLE,
            "Native integration summary unavailable.",
            findings_count=summary.total_findings if summary is not None else 0,
        )


def _object(value: object) -> dict[str, object]:
    return cast(dict[str, object], value) if isinstance(value, dict) else {}


def _expected_metadata(row: _Rows) -> dict[str, str]:
    """Local display values and the finite native metadata contract."""
    summary = row.selected_summary
    if summary is None:
        return (
            {"applicability": "not_applicable"}
            if row.request()["state"] == {"source": "skipped", "absent_target": True}
            else {}
        )
    if isinstance(summary, CiscoMcpScanSummary):
        metadata = {"scan_mode": summary.scan_mode, "targets_scanned": str(summary.targets_scanned)}
        if summary.skipped_inputs:
            metadata["input_coverage"] = "skipped"
    else:
        metadata = {"policy": summary.policy_name}
        if summary.status == CiscoIntegrationStatus.ENABLED:
            if summary.skills_skipped:
                metadata["input_coverage"] = "skipped"
            elif summary.skills_scanned <= 0:
                metadata["input_coverage"] = "incomplete"
    if summary.analyzers_used:
        metadata["analyzers"] = ",".join(summary.analyzers_used)
    if summary.analyzer_gaps:
        metadata["analyzer_gaps"] = ",".join(summary.analyzer_gaps)
    return metadata


def _metadata(expected: dict[str, str], raw: object) -> dict[str, str] | None:
    if not isinstance(raw, list) or len(cast(list[object], raw)) != len(expected):
        return None
    metadata: dict[str, str] = {}
    for item in cast(list[object], raw):
        datum = _object(item)
        field = datum.get("field")
        if not isinstance(field, str) or field not in expected or field in metadata:
            return None
        if field in {"targets_scanned", "input_coverage"}:
            if set(datum) != {"field", "value"} or datum["value"] != expected[field]:
                return None
        elif set(datum) != {"field"}:
            return None
        metadata[field] = expected[field]
    return metadata


def _presentation(row: _Rows) -> tuple[str, CiscoIntegrationStatus, str, int]:
    summary = row.selected_summary
    message = row.context.skip_message
    if message:
        return "skip", CiscoIntegrationStatus.SKIPPED, message, 0
    if summary is not None:
        return "summary", summary.status, summary.message, summary.total_findings
    unavailable = "Cisco scan context unavailable." if row.kind == "skill" else "Cisco MCP scan context unavailable."
    return "context_unavailable", CiscoIntegrationStatus.SKIPPED, unavailable, 0


def _legacy_row(row: _Rows, package_label: str) -> IntegrationResult:
    _, status, message, count = _presentation(row)
    return IntegrationResult(row.name(package_label), status, message, count, _expected_metadata(row))


def _row(row: _Rows, value: object, package_label: str) -> IntegrationResult | None:
    response = _object(value)
    if set(response) != {"kind", "status", "message", "findings", "metadata"} or response["kind"] != row.kind:
        return None
    selector, status, message, count = _presentation(row)
    if (
        response["message"] != selector
        or response["status"] != status
        or type(response["findings"]) is not int
        or response["findings"] != count
    ):
        return None
    metadata = _metadata(_expected_metadata(row), response["metadata"])
    if metadata is None:
        return None
    # Retain the original enum object for terminal rendering.
    return IntegrationResult(row.name(package_label), status, message, count, metadata)


def _project(inputs: tuple[_Rows, ...], package_label: str) -> tuple[IntegrationResult, ...]:
    selected = False

    def prepare() -> dict[str, object]:
        nonlocal selected
        selected = True
        return {"schema": _SCHEMA, "integrations": [row.request() for row in inputs]}

    try:
        reply = runtime_answer(
            _FEATURE,
            "scanner-integration-summary",
            prepare,
            output_limit=_MAX_REPLY,
            deadline=time.monotonic() + 5.0,
        )
    except (RecursionError, ValueError):
        return tuple(row.unavailable(package_label) for row in inputs)
    if reply is None and not selected:
        return tuple(_legacy_row(row, package_label) for row in inputs)
    if reply is not None and set(reply) == {"schema", "integrations"} and reply["schema"] == _SCHEMA:
        values = reply["integrations"]
        if isinstance(values, list):
            items = cast(list[object], values)
            if len(items) == len(inputs):
                return tuple(
                    _row(row, item, package_label) or row.unavailable(package_label)
                    for row, item in zip(inputs, items, strict=True)
                )
    return tuple(row.unavailable(package_label) for row in inputs)


def build_skill_integration_results(
    skill_security_context: SkillSecurityContext, package_label: str = ""
) -> tuple[IntegrationResult, ...]:
    return _project((_Rows("skill", skill_security_context),), package_label)


def build_mcp_integration_results(
    mcp_security_context: McpSecurityContext, package_label: str = ""
) -> tuple[IntegrationResult, ...]:
    return _project((_Rows("mcp", mcp_security_context),), package_label)


def build_integration_results(
    skill_security_context: SkillSecurityContext, mcp_security_context: McpSecurityContext, package_label: str = ""
) -> tuple[IntegrationResult, ...]:
    return _project((_Rows("skill", skill_security_context), _Rows("mcp", mcp_security_context)), package_label)
