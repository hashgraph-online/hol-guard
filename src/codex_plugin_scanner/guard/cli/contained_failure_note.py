"""Deliver the contained sink's failure to the native evidence reporter."""

from __future__ import annotations

import re
import sys
import time
from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..store import GuardStore

_FEATURE = "native-contained-failure-record-v1"
# The reporter that takes a diagnosis and saves a failure the resident misses.
_DIAGNOSIS_FEATURE = "native-contained-failure-record-v2"
# The whole note, including starting the reporter on a loaded host; the
# reporter keeps its own send to the resident shorter and saves the failure
# when the resident does not take it.
_RECORD_BUDGET_SECONDS = 3.0
_CODE = re.compile(r"[a-z0-9_.:-]{1,64}")
_MAX_ELAPSED_MS = 600_000
# The predecessor path still produces these notes when it owns the submission.
UNAUTHORIZED_KIND = "unauthorized"
RECORDED = (
    "HOL Guard recorded this contained run failure. Follow the note above; if the action "
    "fails the same way again, run `hol-guard doctor` and report the reason code."
)
UNRECORDED = (
    "HOL Guard could not record this contained run failure. Follow the note above, and "
    "run `hol-guard doctor` to check the Guard runtime."
)


def record_contained_failure(
    store: GuardStore,
    *,
    harness: str,
    receipt: object,
    reason_code: str,
    exit_code: int,
    payload: Mapping[str, object] | None,
    diagnosis: Mapping[str, object] | None = None,
) -> None:
    """Print the native recording result after the sink prints its own failure."""
    from ..mdm.runtime_request import RequestWithFeatures, runtime_answer

    profile = receipt.get("required_execution_profile") if isinstance(receipt, Mapping) else None
    dispatched = False
    deadline = time.monotonic() + _RECORD_BUDGET_SECONDS

    def mark_dispatched() -> None:
        nonlocal dispatched
        dispatched = True

    def build(features: tuple[str, ...]) -> dict[str, object] | None:
        if _FEATURE not in features:
            return None
        request: dict[str, object] = {
            "guard_home": str(store.guard_home),
            "source": store.guard_source,
            "harness": harness,
            "required_execution_profile": profile if isinstance(profile, str) else None,
            "reason_code": reason_code,
            "exit_code": exit_code,
            "payload": dict(payload) if payload is not None else None,
            "budget_ms": max(0, int((deadline - time.monotonic()) * 1000)),
        }
        reported = _diagnosis(diagnosis)
        if reported and _DIAGNOSIS_FEATURE in features:
            request["diagnosis"] = reported
        return request

    try:
        answer = runtime_answer(
            "hook-evidence-writer-v1",
            "contained-failure-record",
            RequestWithFeatures(build),
            output_limit=2048,
            deadline=deadline,
            on_dispatch=mark_dispatched,
        )
    except Exception:
        answer = None
    if not dispatched or (
        answer is not None and set(answer) == {"use_legacy_route"} and answer.get("use_legacy_route") is True
    ):
        _legacy_record(store, harness, profile, reason_code, exit_code, payload)
        return
    note = answer.get("note") if answer is not None and set(answer) == {"note"} else None
    print(note if isinstance(note, str) and note else UNRECORDED, file=sys.stderr)


def _diagnosis(diagnosis: Mapping[str, object] | None) -> dict[str, object]:
    """The codes and time the reporter accepts; anything else is left out."""
    if diagnosis is None:
        return {}
    reported: dict[str, object] = {
        name: value
        for name in ("cause", "direct_defer")
        if isinstance(value := diagnosis.get(name), str) and _CODE.fullmatch(value)
    }
    elapsed = diagnosis.get("authority_elapsed_ms")
    if isinstance(elapsed, int) and not isinstance(elapsed, bool) and elapsed >= 0:
        reported["authority_elapsed_ms"] = min(elapsed, _MAX_ELAPSED_MS)
    return reported


def _legacy_record(
    store: GuardStore,
    harness: str,
    profile: object,
    reason_code: str,
    exit_code: int,
    payload: Mapping[str, object] | None,
) -> None:
    from ..resident_evidence_client import ResidentEvidenceClient

    fields: dict[str, object] = {
        "harness": harness,
        "kind": profile if isinstance(profile, str) and profile else UNAUTHORIZED_KIND,
        "reason_code": reason_code,
        "exit_code": exit_code,
    }
    if payload is not None:
        fields["payload"] = dict(payload)
    try:
        recorded = ResidentEvidenceClient(store=store).submit_contained_failure(**fields)
    except Exception:
        # Recording is the extra step: whatever stops it, the agent still gets the
        # failure's own reason and exit status, and the note says it was not recorded.
        recorded = False
    print(RECORDED if recorded else UNRECORDED, file=sys.stderr)
