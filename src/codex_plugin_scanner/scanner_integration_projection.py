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


def _metadata(row: _Rows, source: str, raw: object) -> dict[str, str] | None:
    if not isinstance(raw, list) or len(cast(list[object], raw)) > 5:
        return None
    summary = row.selected_summary
    metadata: dict[str, str] = {}
    for item in cast(list[object], raw):
        datum = _object(item)
        field = datum.get("field")
        if not isinstance(field, str) or field in metadata:
            return None
        if field == "targets_scanned":
            if (
                set(datum) != {"field", "value"}
                or not isinstance(summary, CiscoMcpScanSummary)
                or datum["value"] != str(summary.targets_scanned)
            ):
                return None
            metadata[field] = str(summary.targets_scanned)
        elif field == "input_coverage":
            value = datum.get("value")
            if set(datum) != {"field", "value"} or value not in ("skipped", "incomplete") or summary is None:
                return None
            metadata[field] = cast(str, value)
        elif set(datum) != {"field"}:
            return None
        elif field == "applicability" and source == "skip":
            if row.request()["state"] != {"source": "skipped", "absent_target": True}:
                return None
            metadata[field] = "not_applicable"
        elif field == "policy" and isinstance(summary, CiscoSkillScanSummary):
            metadata[field] = summary.policy_name
        elif field == "scan_mode" and isinstance(summary, CiscoMcpScanSummary):
            metadata[field] = summary.scan_mode
        elif field == "analyzers" and summary is not None and summary.analyzers_used:
            metadata[field] = ",".join(summary.analyzers_used)
        elif field == "analyzer_gaps" and summary is not None and summary.analyzer_gaps:
            metadata[field] = ",".join(summary.analyzer_gaps)
        else:
            return None
    # Never let a malformed reply erase known gaps or completeness requirements.
    if summary is not None:
        expected = {"policy"} if isinstance(summary, CiscoSkillScanSummary) else {"scan_mode", "targets_scanned"}
        if summary.analyzers_used:
            expected.add("analyzers")
        if summary.analyzer_gaps:
            expected.add("analyzer_gaps")
        coverage = None
        if isinstance(summary, CiscoMcpScanSummary) and summary.skipped_inputs:
            coverage = "skipped"
        if isinstance(summary, CiscoSkillScanSummary) and summary.status == CiscoIntegrationStatus.ENABLED:
            if summary.skills_skipped:
                coverage = "skipped"
            elif summary.skills_scanned <= 0:
                coverage = "incomplete"
        if coverage is not None:
            expected.add("input_coverage")
        if metadata.get("input_coverage") != coverage or set(metadata) != expected:
            return None
    return metadata


def _row(row: _Rows, value: object, package_label: str) -> IntegrationResult | None:
    response = _object(value)
    if set(response) != {"kind", "status", "message", "findings", "metadata"} or response["kind"] != row.kind:
        return None
    summary = row.selected_summary
    message = row.context.skip_message
    if message:
        selector = "skip"
    elif summary is not None:
        selector = "summary"
        message = summary.message
    else:
        selector = "context_unavailable"
        message = "Cisco scan context unavailable." if row.kind == "skill" else "Cisco MCP scan context unavailable."
    status = summary.status if summary is not None else CiscoIntegrationStatus.SKIPPED
    count = summary.total_findings if summary is not None else 0
    if (
        response["message"] != selector
        or response["status"] != status
        or type(response["findings"]) is not int
        or response["findings"] != count
    ):
        return None
    metadata = _metadata(row, selector, response["metadata"])
    if metadata is None:
        return None
    # Reuse the original status object for terminal rendering (the enum's string
    # representation and its JSON string are different).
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
        from .scanner_integration_compat import build_mcp_integration_results, build_skill_integration_results

        return tuple(
            value
            for row in inputs
            for value in (
                build_skill_integration_results(cast(SkillSecurityContext, row.context), package_label)
                if row.kind == "skill"
                else build_mcp_integration_results(cast(McpSecurityContext, row.context), package_label)
            )
        )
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
