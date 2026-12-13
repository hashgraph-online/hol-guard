"""Deliver the contained sink's failure to the native evidence reporter."""

from __future__ import annotations

import sys
import time
from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..store import GuardStore

_FEATURE = "native-contained-failure-record-v1"
_RECORD_BUDGET_SECONDS = 0.5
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
        return {
            "guard_home": str(store.guard_home),
            "source": store.guard_source,
            "harness": harness,
            "required_execution_profile": profile if isinstance(profile, str) else None,
            "reason_code": reason_code,
            "exit_code": exit_code,
            "payload": dict(payload) if payload is not None else None,
            "budget_ms": max(0, int((deadline - time.monotonic()) * 1000)),
        }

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
