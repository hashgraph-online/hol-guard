"""Conservative readiness copy for doctor's passive harness diagnostics, decided natively."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import cast

from ..native_runner_authority import NativeRunnerAuthorityError, native_runner_authority

READINESS_REASON_LABELS = {
    "guard_setup_broken": "Check setup warnings",
    "hook_registration_unconfirmed": "Registration incomplete",
    "harness_probe_failed": "CLI check failed",
    "harness_probe_timed_out": "CLI check timed out",
    "harness_probe_not_run": "CLI check not run",
    "hook_evaluation_unverified": "No Guard decision verified",
}


def _native_readiness(diagnostics: Mapping[str, object], op: str, **extra: object) -> dict[str, str] | None:
    probe = json.loads(json.dumps(diagnostics.get("runtime_probe"), default=str))
    try:
        answer = native_runner_authority(
            "harness_diagnostics",
            {"op": op, "setup_status": diagnostics.get("setup_status"), "runtime_probe": probe, **extra},
        ).get("readiness")
    except NativeRunnerAuthorityError:
        return None
    if not isinstance(answer, dict):
        return None
    return {str(key): str(value) for key, value in cast("dict[str, object]", answer).items()}


def doctor_display_readiness(diagnostics: Mapping[str, object]) -> dict[str, str] | None:
    """Select the passive table's reason in Rust, without forwarding projection detail."""
    projected = diagnostics.get("runtime_readiness")
    fields = projected if isinstance(projected, Mapping) else {}
    state, reason = fields.get("state"), fields.get("reason_code")
    return _native_readiness(
        diagnostics,
        "readiness_display",
        projected_state="unknown" if state == "unknown" else None,
        projected_reason=reason if isinstance(reason, str) and reason in READINESS_REASON_LABELS else None,
    )


def doctor_runtime_readiness(diagnostics: Mapping[str, object]) -> dict[str, str]:
    """The native ``harness_diagnostics`` readiness for one harness's diagnostics.

    It never passes: doctor's probes do not verify an authenticated Guard
    decision in the loaded harness session.
    """

    answer = _native_readiness(diagnostics, "readiness")
    if answer is not None:
        return answer
    # Doctor still reports when the runtime cannot answer; readiness stays unproven.
    return {
        "state": "unknown",
        "reason_code": "native_runtime_unavailable",
        "detail": "The native runtime did not answer, so no authenticated Guard decision was verified.",
    }
