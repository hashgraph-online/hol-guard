"""Bound the verification facts sent to the installed native projector."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping
from typing import cast

from .guard.mdm.runtime_request import runtime_answer
from .quality_artifact_legacy import (
    VerificationSummaryContractError,
    legacy_shareable_verification,
    shareable_check_name,
    shareable_transport,
)
from .verification_case import VerificationResult

_FEATURE = "native-submit-quality-verification-v1"
_SCHEMA = "guard.submit-quality-verification.v1"
_MAX_ROWS = 2048
_MAX_WIRE = 256 * 1024
_DEADLINE_SECONDS = 5.0


class QualityArtifactProjectionError(RuntimeError):
    """A selected native projector failed to produce a safe artifact."""

    def __init__(self) -> None:
        super().__init__("Submission artifact not written: native verification summary unavailable.")


def _label_digest(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8", errors="surrogatepass")).hexdigest()


def _request(verification: VerificationResult) -> str | None:
    if len(verification.cases) + len(verification.traces) > _MAX_ROWS:
        return None
    # Bound this pass before materializing an oversized encoded request.
    size_floor = sum(len(case.component) + len(case.classification) for case in verification.cases) + sum(
        len(trace.component) for trace in verification.traces
    )
    if size_floor > _MAX_WIRE:
        return None
    cases: list[dict[str, object]] = []
    traces: list[dict[str, object]] = []
    for case in verification.cases:
        name_prefix, separator, _ = case.name.partition(":")
        cases.append(
            {
                "component": case.component,
                "classification": case.classification,
                # No verification name, dynamic label, transcript, or path crosses the wire.
                "name_digest": _label_digest(name_prefix),
                "has_suffix": bool(separator),
                "passed": case.passed,
            }
        )
    for trace in verification.traces:
        traces.append(
            {
                "component": trace.component,
                "transport_digest": _label_digest(trace.transport) if trace.transport is not None else None,
                "returncode": trace.returncode,
                "timed_out": trace.timed_out,
            }
        )
    body = {"schema": _SCHEMA, "verify_pass": verification.verify_pass, "cases": cases, "traces": traces}
    try:
        wire = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
        size = len(wire.encode("utf-8"))
    except UnicodeEncodeError:
        # Some source-mode invocations hold undecodable names inside typed fields.
        return None
    return wire if size <= _MAX_WIRE else None


def _read_projection(reply: Mapping[str, object], verification: VerificationResult) -> dict[str, object]:
    if set(reply) != {"schema", "verification"} or reply["schema"] != _SCHEMA:
        raise QualityArtifactProjectionError()
    value = reply["verification"]
    if not isinstance(value, dict):
        raise QualityArtifactProjectionError()
    result = cast(dict[str, object], value)
    if (
        set(result) != {"verify_pass", "workspace", "cases", "traces"}
        or result["workspace"] != "."
        or result["verify_pass"] is not verification.verify_pass
    ):
        raise QualityArtifactProjectionError()
    cases = result["cases"]
    traces = result["traces"]
    if not isinstance(cases, list) or not isinstance(traces, list):
        raise QualityArtifactProjectionError()
    case_rows = cast(list[object], cases)
    trace_rows = cast(list[object], traces)
    if len(case_rows) != len(verification.cases) or len(trace_rows) != len(verification.traces):
        raise QualityArtifactProjectionError()
    for value, case in zip(case_rows, verification.cases, strict=True):
        if not isinstance(value, dict):
            raise QualityArtifactProjectionError()
        row = cast(dict[str, object], value)
        if (
            set(row) != {"component", "name", "passed", "message", "classification"}
            or row["component"] != case.component
            or row["classification"] != case.classification
            or row["passed"] is not case.passed
            or row["message"] != ""
            or not isinstance(row["name"], str)
            or row["name"] != shareable_check_name(case.name, f"{case.component} {case.classification}")
        ):
            raise QualityArtifactProjectionError()
    for value, trace in zip(trace_rows, verification.traces, strict=True):
        if not isinstance(value, dict):
            raise QualityArtifactProjectionError()
        row = cast(dict[str, object], value)
        if (
            set(row) != {"component", "transport", "returncode", "timed_out"}
            or row["component"] != trace.component
            or type(row["returncode"]) is not type(trace.returncode)
            or row["returncode"] != trace.returncode
            or row["timed_out"] is not trace.timed_out
            or row["transport"] != shareable_transport(trace.transport)
        ):
            raise QualityArtifactProjectionError()
    return result


def shareable_verification(verification: VerificationResult) -> dict[str, object]:
    selected = False

    def build_selected_request() -> str | None:
        # The runtime asks for the request only after selecting a compatible
        # provider. Preflight refusals after that point are not compatibility.
        nonlocal selected
        selected = True
        return _request(verification)

    try:
        reply = runtime_answer(
            _FEATURE,
            "submit-quality-verification",
            build_selected_request,
            output_limit=_MAX_WIRE * 3,
            deadline=time.monotonic() + _DEADLINE_SECONDS,
            bounded_input=True,
        )
    except RecursionError:
        # An overnested native reply must leave the artifact untouched.
        raise QualityArtifactProjectionError() from None
    if reply is None:
        if selected:
            raise QualityArtifactProjectionError()
        # Pure installations still need submit until a verified projector can
        # be provisioned for their CLI and Marketplace entry points.
        try:
            return legacy_shareable_verification(verification)
        except VerificationSummaryContractError:
            raise QualityArtifactProjectionError() from None
    try:
        return _read_projection(reply, verification)
    except VerificationSummaryContractError:
        raise QualityArtifactProjectionError() from None
