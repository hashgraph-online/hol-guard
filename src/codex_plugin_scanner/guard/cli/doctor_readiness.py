"""Conservative readiness copy for doctor's passive harness diagnostics, decided natively."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from typing import cast

from ..native_runner_authority import (
    NativeRunnerAuthorityError,
    NativeRunnerAuthorityRefusalError,
    native_runner_authority,
)

READINESS_REASON_LABELS = {
    "guard_setup_broken": "Check setup warnings",
    "hook_registration_unconfirmed": "Registration incomplete",
    "harness_probe_failed": "CLI check failed",
    "harness_probe_timed_out": "CLI check timed out",
    "harness_probe_not_run": "CLI check not run",
    "hook_evaluation_unverified": "No Guard decision verified",
}


_DISPLAY_BUDGET_SECONDS = 5.0
_LEGACY_DISPLAY_REFUSAL = "native_runner_authority_invalid"


def _native_readiness(
    diagnostics: Mapping[str, object], op: str, *, deadline: float | None = None, **extra: object
) -> dict[str, str] | None:
    probe = json.loads(json.dumps(diagnostics.get("runtime_probe"), default=str))
    args = {"op": op, "setup_status": diagnostics.get("setup_status"), "runtime_probe": probe, **extra}
    answer = (
        native_runner_authority("harness_diagnostics", args, deadline_monotonic=deadline)
        if deadline is not None
        else native_runner_authority("harness_diagnostics", args)
    ).get("readiness")
    if (
        not isinstance(answer, dict)
        or answer.get("state") not in ("unknown", "fail")
        or not isinstance(answer.get("reason_code"), str)
    ):
        return None
    return {str(key): str(value) for key, value in cast("dict[str, object]", answer).items()}


def _unavailable_readiness() -> dict[str, str]:
    return {
        "state": "unknown",
        "reason_code": "native_runtime_unavailable",
        "detail": "The native runtime did not answer, so no authenticated Guard decision was verified.",
    }


def doctor_display_readiness(diagnostics: Mapping[str, object]) -> dict[str, str]:
    """Select the passive table's reason in Rust, without forwarding projection detail."""
    projected = diagnostics.get("runtime_readiness")
    fields = projected if isinstance(projected, Mapping) else {}
    state, reason = fields.get("state"), fields.get("reason_code")
    projected_reason = reason if isinstance(reason, str) and reason in READINESS_REASON_LABELS else None
    deadline = time.monotonic() + _DISPLAY_BUDGET_SECONDS
    try:
        answer = _native_readiness(
            diagnostics,
            "readiness_display",
            deadline=deadline,
            projected_state="unknown" if state == "unknown" else None,
            projected_reason=projected_reason,
        )
    except NativeRunnerAuthorityRefusalError as error:
        # Before this operation existed, an authenticated, otherwise healthy
        # renderer answered with the invalid-operation code. Don't repeat
        # a transport outage, a timed-out request or any other refusal.
        if str(error) == _LEGACY_DISPLAY_REFUSAL and time.monotonic() < deadline:
            try:
                answer = _native_readiness(diagnostics, "readiness", deadline=deadline)
            except NativeRunnerAuthorityError:
                answer = None
        else:
            answer = None
    except NativeRunnerAuthorityError:
        answer = None
    else:
        if answer is not None:
            return answer

    readiness = answer if answer is not None else _unavailable_readiness()
    if readiness["state"] == "unknown" and state == "unknown" and projected_reason is not None:
        readiness["reason_code"] = projected_reason
    return readiness


def doctor_runtime_readiness(diagnostics: Mapping[str, object]) -> dict[str, str]:
    """Classify one harness using the native runtime; doctor cannot verify a pass."""
    try:
        answer = _native_readiness(diagnostics, "readiness")
    except NativeRunnerAuthorityError:
        answer = None
    return answer if answer is not None else _unavailable_readiness()
