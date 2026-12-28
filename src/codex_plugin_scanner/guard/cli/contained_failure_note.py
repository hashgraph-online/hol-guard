"""Deliver the contained sink's failure to the native evidence reporter."""

from __future__ import annotations

import re
import sys
import time
from collections.abc import Mapping
from typing import TYPE_CHECKING

from ..hook_review.hook_fail_closed import EVIDENCE_DELIVERY

if TYPE_CHECKING:
    from ..store import GuardStore

_WRITER = EVIDENCE_DELIVERY["writer"]
_REPORT = _WRITER["transport"]["contained"]
_FEATURE = _REPORT["feature"]
_DIAGNOSIS_FEATURE = _REPORT["diagnosis"]
_CODE = re.compile(_REPORT["code_pattern"])
UNAUTHORIZED_KIND = _REPORT["legacy"]["unauthorized"]
UNRECORDED, RECORDED = _REPORT["legacy"]["notes"]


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
    deadline = time.monotonic() + _REPORT["budget_ms"] / 1000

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
            _WRITER["features"]["receipt"],
            _REPORT["command"],
            RequestWithFeatures(build),
            # Select the reporter before dispatch. A bundled reporter can
            # spool a missed event without replacing the running writer.
            extra_features=(_FEATURE,),
            allow_bundled_helper=True,
            output_limit=_REPORT["output_limit"],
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
        for name in _REPORT["codes"]
        if isinstance(value := diagnosis.get(name), str) and _CODE.fullmatch(value)
    }
    elapsed = diagnosis.get("authority_elapsed_ms")
    if isinstance(elapsed, int) and not isinstance(elapsed, bool) and elapsed >= 0:
        reported["authority_elapsed_ms"] = min(elapsed, _REPORT["max_elapsed_ms"])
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
