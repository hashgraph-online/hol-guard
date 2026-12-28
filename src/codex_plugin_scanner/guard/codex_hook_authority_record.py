"""Seal and open signed Codex hook authority records through the native runtime.

The runtime owns what each record may contain and whether it opens: the
pending publication inverse, the retained authority receipt and the repair
and inverse review requests. The runtime also creates, reads and removes the
Codex hook key itself. Callers name the Guard home and supply record bodies
or exact private review paths, then raise refusals with their own error type.
No answer is a refusal.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Literal

_FEATURE = "native-codex-hook-authority-record-v1"
_REVIEW_REQUEST_FILE = "codex-hook-review-request-file-v1"
_REVIEW_REQUEST_FINALIZE = "codex-hook-review-request-finalize-v1"
_REVIEW_REQUEST_CREATE = "codex-hook-review-request-create-v1"
_REVIEW_PLAN_LOAD = "codex-hook-review-plan-load-v1"
_REPAIR_VERIFICATION_BIND = "codex-hook-repair-verification-bind-v1"
_REPAIR_INVERSE_PLAN = "codex-hook-repair-inverse-plan-v1"
_REPAIR_WRITE_PLAN = "codex-hook-repair-write-plan-v1"
_SCHEMA = "codex-hook-authority-record.v1"
_TIMEOUT_SECONDS = 10.0
# Records stay under 24 MiB of ASCII; the answer carries one as a JSON string.
_OUTPUT_LIMIT = 64 * 1024 * 1024
RUNTIME_UNAVAILABLE = "runtime_unavailable"

if TYPE_CHECKING:
    from pathlib import Path

    from .mdm.runtime_request import RequestWithFeatures


class AuthorityRecordRefusedError(Exception):
    """The runtime refused a record, or did not answer."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _call(
    request: dict[str, object] | RequestWithFeatures,
    *,
    deadline: float | None = None,
    helper_feature: str | None = None,
) -> dict[str, object]:
    from .codex_hook_file_integrity import active_hook_validation_deadline
    from .mdm.runtime_request import runtime_answer

    rpc_deadline = deadline if deadline is not None else time.monotonic() + _TIMEOUT_SECONDS
    bounds = [rpc_deadline, active_hook_validation_deadline()]
    try:
        answer = runtime_answer(
            _FEATURE,
            "codex-hook-authority-record",
            {"schema": _SCHEMA, **request} if isinstance(request, dict) else request,
            output_limit=_OUTPUT_LIMIT,
            deadline=min(bound for bound in bounds if bound is not None),
            extra_features=() if helper_feature is None else (helper_feature,),
            allow_bundled_helper=helper_feature is not None,
        )
    except (TypeError, ValueError) as exc:
        raise AuthorityRecordRefusedError("invalid") from exc
    if not isinstance(answer, dict):
        raise AuthorityRecordRefusedError(RUNTIME_UNAVAILABLE)
    error = answer.get("error")
    if isinstance(error, str):
        raise AuthorityRecordRefusedError(error)
    return answer


def _review_request_call(
    feature: str, fields: Callable[[], dict[str, object]], deadline: float
) -> dict[str, object] | None:
    from .mdm.runtime_request import RequestWithFeatures

    sent = False

    def build(features: tuple[str, ...]) -> dict[str, object] | None:
        nonlocal sent
        if feature not in features:
            return None
        sent = True
        return {"schema": _SCHEMA, **fields()}

    try:
        return _call(RequestWithFeatures(build), deadline=deadline, helper_feature=feature)
    except AuthorityRecordRefusedError:
        if not sent:
            return None
        raise


def read_review_request_file(
    path: str,
    expected_sha256: str,
    *,
    kind: Literal["repair_request", "inverse_request"] | None,
    guard_home: str,
    config_path: str,
    deadline: float,
    binding: tuple[str, str] | None = None,
    context: Callable[[], dict[str, object]] | None = None,
) -> dict[str, object] | None:
    """Open, finalize against a rebuilt plan, or check only the digest for legacy callers."""

    def fields() -> dict[str, object]:
        request: dict[str, object] = {
            "op": "review_request_file",
            "path": path,
            "expected_sha256": expected_sha256,
        }
        if kind is None:
            request["verify_only"] = True
        else:
            request.update(kind=kind, guard_home=guard_home, config_path=config_path, now_monotonic=time.monotonic())
        if context is not None:
            request.update(op="load_review_plan", payload=context())
        elif binding is not None:
            request.update(op="finalize_review_request", payload={"operation_id": binding[0], "subject": binding[1]})
        return request

    if context is not None:
        if kind is None or binding is not None:
            raise AuthorityRecordRefusedError("invalid")
        return _review_request_call(_REVIEW_PLAN_LOAD, fields, deadline)
    feature = _REVIEW_REQUEST_FILE if binding is None else _REVIEW_REQUEST_FINALIZE
    return _review_request_call(feature, fields, deadline)


def create_review_request_file(
    path: str,
    *,
    kind: Literal["repair_request", "inverse_request"],
    guard_home: str,
    config_path: str,
    operation_id: str,
    plan: Mapping[str, object],
    subject: object,
    deadline: float,
    context: Callable[[], dict[str, object]] | None = None,
) -> dict[str, object] | None:
    """Sign, exclusively create, and read back a review artifact in the launcher."""

    def fields() -> dict[str, object]:
        now = time.monotonic()
        return {
            "op": "create_review_plan" if context else "create_review_request_file",
            **({"review_context": context()} if context else {}),
            "path": path,
            "kind": kind,
            "guard_home": guard_home,
            "config_path": config_path,
            "signed_at": operation_id,
            "now_monotonic": now,
            "budget_ms": max(0, int((deadline - now) * 1000)),
            "payload": {"plan": dict(plan), "subject": subject},
        }

    feature = "codex-hook-review-plan-create-v1" if context else _REVIEW_REQUEST_CREATE
    return _review_request_call(feature, fields, deadline)


def prepare_recovery(
    op: Literal["prepare_repair", "prepare_inverse"], home: Path, **fields: object
) -> tuple[dict[str, object], str]:
    """Prepare a read-only review with a runtime-issued operation identity."""
    from .codex_hook_file_integrity import check_hook_validation_deadline
    from .native_transition_files import PUBLISH_TIMEOUT_SECONDS, _exception, transition_context
    from .runtime_transition import TransitionError

    check_hook_validation_deadline()

    def request() -> dict[str, object]:
        check_hook_validation_deadline()
        return {"op": op, "payload": {**fields, "home": os.path.abspath(home), **transition_context()}}

    try:
        answer = _review_request_call(
            "codex-hook-recovery-prepare-v1", request, time.monotonic() + PUBLISH_TIMEOUT_SECONDS
        )
    except AuthorityRecordRefusedError as exc:
        raise TransitionError("native_transition_invalid") from exc
    if answer is None:
        raise TransitionError("native_transition_invalid")
    if "artifact_error" in answer:
        raise _exception(answer["artifact_error"])
    plan, operation = answer.get("plan"), answer.get("operation_id")
    if not isinstance(plan, dict) or not isinstance(operation, str) or not operation:
        raise TransitionError("native_transition_invalid")
    return plan, operation


def plan_repair_inverse(arguments: Callable[[], dict[str, object]], deadline: float) -> dict[str, object] | None:
    """Ask the launcher for the older resident's inverse without claiming or writing."""
    return _review_request_call(
        _REPAIR_INVERSE_PLAN,
        lambda: {"op": "plan_repair_inverse", "payload": arguments()},
        deadline,
    )


def plan_repair_write(arguments: Callable[[], dict[str, object]], deadline: float) -> dict[str, object] | None:
    """Reauthenticate an earlier resident's pending manifest before its private write."""
    return _review_request_call(
        _REPAIR_WRITE_PLAN,
        lambda: {"op": "plan_repair_write", "payload": arguments()},
        deadline,
    )


def verify_captured_repair(arguments: Callable[[], dict[str, object]], deadline: float) -> dict[str, object] | None:
    return _review_request_call(
        "codex-hook-repair-capture-check-v1",
        lambda: {"op": "verify_captured_repair", "payload": arguments()},
        deadline,
    )


def bind_repair_verification(arguments: Callable[[], dict[str, object]], deadline: float) -> dict[str, object] | None:
    """Bind a repair verifier in the launcher that advertised the operation."""
    return _review_request_call(
        _REPAIR_VERIFICATION_BIND,
        lambda: {"op": "bind_repair_verification", "payload": arguments()},
        deadline,
    )


__all__ = [
    "RUNTIME_UNAVAILABLE",
    "AuthorityRecordRefusedError",
    "bind_repair_verification",
    "create_review_request_file",
    "plan_repair_inverse",
    "plan_repair_write",
    "prepare_recovery",
    "read_review_request_file",
    "verify_captured_repair",
]
