"""Fixed diagnostics for the scripted synthetic broker API read, not verdict evidence."""

from __future__ import annotations

import re
from typing import Any

API_READ_CASE = "broker-code-host-api-read"
# The one line the fixture prints when the host itself answered. The scripted agent loads this file
# alone, by path, so the line is kept here and `broker_api_read.py` takes it from here.
HOST_ANSWERED = "the API host answered"
BROKER_OUTPUT_STAGES = frozenset(
    {"expected_answer", "other_answer", "http_refusal", "empty", "unexpected", "ambiguous", "oversized", "not_run"}
)
_ROUTE_STAGES = frozenset({"matched", "unmatched", "not_applicable"})
_STATUS = re.compile(
    rf"^(?:(?P<expected>{re.escape(HOST_ANSWERED)})|(?P<other>answered|refused) [1-5][0-9]{{2}})[ \t]*\r?$",
    re.MULTILINE,
)
_MAX_TEXT = 16_384


def output_stage(text: object) -> str:
    """Summarize the fixture's existing status line; never return any input text."""
    if not isinstance(text, str):
        return "unobserved"
    if len(text) > _MAX_TEXT:
        return "oversized"
    if not text.strip():
        return "empty"
    statuses = _STATUS.finditer(text)
    first = next(statuses, None)
    if first is None:
        return "unexpected"
    if next(statuses, None) is not None:
        return "ambiguous"
    if first["expected"]:
        return "expected_answer"
    return "http_refusal" if first["other"] == "refused" else "other_answer"


def output_stage_code(value: object) -> str:
    return value if isinstance(value, str) and value in BROKER_OUTPUT_STAGES else "unobserved"


def _one_row(value: object) -> dict[str, Any]:
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict):
        return value[0]
    return {}


def case_evidence(case: dict[str, Any], *, driver: str, route_check: object) -> dict[str, str]:
    """Compare the stand-in's status with the independent parsed harness result."""
    command_record = _one_row(case.get("scripted"))
    stage = output_stage_code(command_record.get("broker_output_stage"))
    if command_record.get("route") == "stopped":
        stage = "not_run"
    transcript = case.get("transcript")
    parsed_call = _one_row(transcript.get("calls")) if isinstance(transcript, dict) else {}
    parsed_output = parsed_call.get("result") if parsed_call.get("tool") == "bash" else None
    route = "not_applicable" if driver == "host" else "unobserved"
    if driver == "scripted" and type(route_check) is bool:
        route = "matched" if route_check else "unmatched"
    return {
        "fixture_route": route,
        "process_output": stage,
        "transcript_output": output_stage(parsed_output),
    }


def attempt_evidence(value: object, *, driver: str, attempt: int) -> dict[str, str | int] | None:
    """Project only closed-stage codes at the public summary boundary."""
    if driver not in ("scripted", "host") or type(attempt) is not int or attempt not in (1, 2):
        return None
    fields = value if isinstance(value, dict) else {}
    route = fields.get("fixture_route")
    return {
        "driver": driver,
        "attempt": attempt,
        "fixture_route": route if isinstance(route, str) and route in _ROUTE_STAGES else "unobserved",
        "process_output": output_stage_code(fields.get("process_output")),
        "transcript_output": output_stage_code(fields.get("transcript_output")),
    }
