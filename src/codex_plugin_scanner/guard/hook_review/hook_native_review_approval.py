"""Queue native PreToolUse pauses while Rust remains the semantic authority."""

from __future__ import annotations

import logging
import sqlite3
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from ..native_guard_store import NativeGuardStoreUnavailable
from ..native_hook_adapter import NativeHookAdapterError, native_review_input
from ..native_hook_edge import review_evidence_parts
from ..native_hook_render import (
    native_exact_command_block_response,
    native_saved_decision_response,
)
from ..native_hook_review_binding import (
    AdmissionWriter,
    relay_launch,
)
from ..native_hook_review_pause import (
    NativeHookReviewPauseError,
    NativeHookReviewReuseCompletionError,
)
from ..native_package_review_plan import native_package_review_response
from ..store_approval_queries import hook_approval_center_url as native_review_approval_center_url
from ..store_policy_integrity_handoff import policy_integrity_material
from .hook_fail_closed import (
    PAUSE_DELIVERY,
    fail_closed_pre_tool,
)
from .hook_native_review_pause_selection import require_review_time, select_review_pause

if TYPE_CHECKING:
    from ..native_payload_facts import ReviewPayloadFacts
    from ..native_stdio import NestedExchange
    from ..store import GuardStore

_LOGGER = logging.getLogger(__name__)


def _policy_binding_failed(harness: str, guard_home: Path, deadline: float | None = None) -> dict[str, object]:
    return fail_closed_pre_tool(
        harness,
        **PAUSE_DELIVERY["failures"]["binding"],
        deadline=deadline,
        guard_home=guard_home,
    )


def pause_native_pre_tool_for_approval(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    native_result: Mapping[str, object],
    native_receipt: Mapping[str, object] | None,
    workspace: Path | None,
    guard_home: Path,
    home_dir: Path | None = None,
    deadline: float | None = None,
    claim_saved_approval: bool = True,
    claimed_saved_allow_hash: str | None = None,
    claimed_approval_request_id: str | None = None,
    local_cli_rule: Mapping[str, object] | None = None,
    review_evidence: Mapping[str, object] | None = None,
    exact_command_block: object = None,
    nested: NestedExchange | None = None,
    queue_stamp: object = None,
) -> dict[str, object]:
    """Answer a native review from the edge's custom extension rule and review evidence."""
    launch = relay_launch(workspace, home_dir, claim=claim_saved_approval, claimed=claimed_saved_allow_hash is not None)

    custom_value = None if local_cli_rule is None else local_cli_rule.get("harness_response")
    custom = custom_value if isinstance(custom_value, dict) else None
    # Rust already settled custom blocks. A grant still needs the policy
    # binding, the retry binding and the exact-action token in the same round
    # trip; the saved-decision lookup and the queued request bind that one
    # token. Missing evidence fails closed.
    evidence = review_evidence_parts(review_evidence)
    facts = cast("ReviewPayloadFacts | None", review_evidence.get("payload_facts") if review_evidence else None)
    if evidence is None or facts is None:
        _LOGGER.warning("Native review for %s arrived without the edge's review evidence", harness)
        return _policy_binding_failed(harness, guard_home, deadline)
    valid, identity, exact_token, once_only_reason = evidence
    if not valid:
        return _policy_binding_failed(harness, guard_home, deadline)
    package_approval: dict[str, str] | None = None
    responses = {"custom": custom}

    def package() -> bool:
        nonlocal package_approval
        outcome = native_package_review_response(
            store,
            review_reason=facts["package_review_reason"],
            harness=harness,
            payload=payload,
            native_result=native_result,
            workspace=workspace,
            guard_home=guard_home,
            home_dir=home_dir,
            deadline=deadline,
        )
        package_approval = outcome.package_approval
        responses["package"] = outcome.response
        return outcome.response is not None

    writer: AdmissionWriter | None = None

    def delivery(step: dict[str, Any]) -> dict[str, object]:
        nonlocal writer
        if step["op"] == "command_block":
            command_block = native_exact_command_block_response(
                store,
                harness=harness,
                command=facts["launch_target"] if facts["is_command"] else None,
                native_result=native_result,
                workspace=workspace,
                edge_hint=exact_command_block,
                deadline=deadline,
            )
            return {"ok": True, "response": command_block}
        if step["op"] == "saved_decision":
            responses["saved"] = native_saved_decision_response(
                store,
                harness=harness,
                token=exact_token,
                artifact_id=facts["artifact_id"],
                native_result=native_result,
                workspace=workspace,
                deadline=deadline,
                payload=payload,
                home_dir=home_dir,
            )
            return {
                "ok": True,
                "answered": responses["saved"] is not None,
                "expired": deadline is not None and time.monotonic() >= deadline,
            }
        if step["op"] == "record":
            if writer is None:
                return {"ok": False}
            return {"ok": True, "unknown": writer.record(step["route"], step["action"])}
        if step["op"] == "selected":
            response = step["response"] if step["source"] == "admit" else responses.get(step["source"])
            if not isinstance(response, dict):
                return {"ok": False}
            writer = AdmissionWriter(store, harness, payload, response.get("approval_reuse_status"), launch)
            return {
                "ok": True,
                "response": response,
                "bridge": callable(writer.bridge),
                "direct": callable(writer.direct),
                "legacy": callable(writer.legacy),
            }
        queued = queue_native_pre_tool_review(
            store,
            harness=harness,
            payload=payload,
            native_result=native_result,
            native_receipt=native_receipt,
            workspace=workspace,
            guard_home=guard_home,
            home_dir=home_dir,
            deadline=deadline,
            exact_token=exact_token,
            once_only_reason=once_only_reason,
            approval_center_url=native_review_approval_center_url(store),
            review_binding=identity,
            connector_candidate=facts["connector_candidate"],
            package_approval=package_approval,
            queue_stamp=queue_stamp,
            silent=None,
            respond={"native_review": {}},
        )
        if queued is None:
            return {"ok": True, "queued": False}
        setup = queued.get("connector_setup")
        return {
            "ok": True,
            "queued": True,
            "response": queued.get("hook_response"),
            "home": str(guard_home),
            "expired": deadline is not None and time.monotonic() >= deadline,
            "approval": {
                key: value
                for key in ("approval_url", "request_id", "approval_center_url")
                if isinstance(value := queued.get(key), str)
            },
            "setup": {key: setup[key] for key in ("setup_reason", "verdict_fields") if key in setup}
            if isinstance(setup, dict)
            else None,
        }

    try:
        selection = select_review_pause(
            store,
            harness=harness,
            facts=facts,
            workspace=workspace,
            identity=identity,
            deadline=deadline,
            claim_saved_approval=claim_saved_approval,
            claimed_saved_allow_hash=claimed_saved_allow_hash,
            claimed_approval_request_id=claimed_approval_request_id,
            saved=False,
            custom=custom is not None,
            verdict=native_result,
            payload=payload,
            relay_launch=launch,
            package=package,
            delivery=delivery,
            nested=nested,
        )
    except NativeHookReviewReuseCompletionError:
        require_review_time(deadline)
        return fail_closed_pre_tool(
            harness,
            **PAUSE_DELIVERY["failures"]["completion"],
            guard_home=guard_home,
            deadline=deadline,
        )
    except NativeHookReviewPauseError:
        require_review_time(deadline)
        return _policy_binding_failed(harness, guard_home, deadline)

    if selection.response is None:
        return _policy_binding_failed(harness, guard_home, deadline)
    return selection.response


def queue_native_pre_tool_review(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    native_result: Mapping[str, object],
    native_receipt: Mapping[str, object] | None,
    workspace: Path | None,
    guard_home: Path,
    exact_token: str | None,
    review_binding: str | None,
    home_dir: Path | None = None,
    deadline: float | None = None,
    once_only_reason: str | None = None,
    approval_center_url: str | None = None,
    connector_candidate: bool = False,
    bound_bash: Mapping[str, object] | None = None,
    package_approval: Mapping[str, str] | None = None,
    queue_stamp: object = None,
    silent: bool | None = None,
    respond: dict[str, object] | None = None,
) -> dict[str, object] | None:
    # The edge supplies validated evidence. The store checks the binding
    # against the exact queue input, including the prepared Bash reply.
    queue = getattr(store, "queue_native_review_pause_effect", None)
    if not callable(queue):
        queue = getattr(store, "queue_native_review", None)
    if not callable(queue):
        return None
    try:
        delivery: dict[str, object] = {"stamp": queue_stamp, "respond": respond is not None}
        review_input = native_review_input(
            harness,
            payload,
            dict(
                result=native_result,
                native_receipt=native_receipt,
                approval_center_url=(
                    native_review_approval_center_url(store) if approval_center_url is None else approval_center_url
                ),
                guard_home=str(guard_home),
                review_binding=review_binding,
                exact_token=exact_token,
                once_only_reason=once_only_reason,
                bound_bash=bound_bash,
                package_approval=package_approval,
            ),
            workspace=workspace,
            home_dir=home_dir,
            connector_candidate=connector_candidate,
            queue=delivery,
            deadline=deadline,
        )
    except (OSError, RuntimeError, TypeError, ValueError, KeyError) as error:
        # Never make an action approvable when its details could not be safely presented.
        # Exception messages can contain private tool input; log only the error class and, for
        # native adapter outages, its fixed reason code (unavailable, deadline, size).
        reason = error.code if isinstance(error, NativeHookAdapterError) else type(error).__name__
        _LOGGER.warning("Native review presentation failed for native review (%s)", reason)
        return None
    now = datetime.now(tz=timezone.utc).isoformat()
    try:
        reserve = delivery.get("notice_ms")
        claude_key = _claude_notice_key(store, deadline, reserve / 1000) if type(reserve) is int else None
        remaining_ms = None if deadline is None else max(0, int((deadline - time.monotonic()) * 1000))
        stored = queue(
            None,
            now,
            review_input=review_input,
            hint={"deadline_left_ms": remaining_ms},
            silent=silent,
            claude_key=claude_key,
            codex_live_wait=delivery.get("wait"),
            respond=respond,
            bound_bash=bound_bash is not None,
        )
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error) as error:
        # The action fails closed. Only the store's fixed reason code, never an
        # exception message that can carry tool input, reaches the log.
        reason = error.reason if isinstance(error, NativeGuardStoreUnavailable) else type(error).__name__
        _LOGGER.warning("Native review queue failed for native review (%s)", reason)
        return None
    return stored if isinstance(stored, dict) else None


def _claude_notice_key(store: object, deadline: float | None, reserve: float) -> dict[str, str] | None:
    """The integrity key a prompted Claude review's notice is signed with, or ``None``.

    The notice is best effort, as the retired Python notice was: without an
    integrity key, or once reading it leaves too little of the hook deadline
    for the queue write, the review still queues and the hook falls back to
    its ordinary prompt. The key goes in the store request's top-level
    ``integrity_key_b64`` and ``integrity_key_id`` args, which the request
    digest never covers.
    """

    if deadline is not None and deadline - time.monotonic() <= reserve:
        return None
    key = policy_integrity_material(cast("GuardStore", store), create=True)
    if key is None or (deadline is not None and deadline - time.monotonic() <= reserve):
        return None
    return key


__all__ = [
    "pause_native_pre_tool_for_approval",
    "queue_native_pre_tool_review",
]
