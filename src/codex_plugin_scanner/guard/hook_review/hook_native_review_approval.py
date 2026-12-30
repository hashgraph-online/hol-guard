"""Queue native PreToolUse pauses while Rust remains the semantic authority."""

from __future__ import annotations

import logging
import sqlite3
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, cast

from ..native_guard_store import NativeGuardStoreUnavailable
from ..native_hook_adapter import NativeHookAdapterError, native_review_input
from ..native_hook_availability import offline_availability
from ..native_hook_edge import review_evidence_parts
from ..native_hook_edge_envelope import queue_delivery, queued_review_verdict
from ..native_hook_render import (
    native_exact_command_block_response,
    native_render_cli,
    native_render_containment_review,
    native_saved_decision_response,
)
from ..native_hook_review_binding import (
    admit_accepted_call,
    native_review_settle,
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
    kept_for_retry,
    render_pre_tool_review,
    render_review_queue_failure,
)
from .hook_native_review_pause_selection import require_review_time, select_review_pause

if TYPE_CHECKING:
    from ..native_payload_facts import ReviewPayloadFacts
    from ..store import GuardStore

_LOGGER = logging.getLogger(__name__)
_DISPATCH = {tuple(pair): operation for pair, operation in PAUSE_DELIVERY["dispatch"]}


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
    queue_stamp: object = None,
) -> dict[str, object]:
    """Answer a native review from the edge's custom extension rule and review evidence."""
    launch = relay_launch(workspace, home_dir, claim=claim_saved_approval, claimed=claimed_saved_allow_hash is not None)

    def deliver(response: dict[str, object], *, pause_action: str) -> dict[str, object]:
        return admit_accepted_call(
            store,
            harness=harness,
            payload=payload,
            response=response,
            pause_action=pause_action,
            relay_launch=launch,
            claim_saved_approval=claim_saved_approval,
            claimed=claimed_saved_allow_hash is not None,
        )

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
    # A saved block on the exact command, such as a Guard Cloud policy rule,
    # wins over an exact-action allow or a pending once approval.
    command_block = native_exact_command_block_response(
        store,
        harness=harness,
        command=facts["launch_target"] if facts["is_command"] else None,
        native_result=native_result,
        workspace=workspace,
        edge_hint=exact_command_block,
        deadline=deadline,
    )
    # An exact-command block is the highest-precedence local outcome. It is
    # already bound to this review, so preserve it even when the hook deadline
    # has expired and no further resident call can be started.
    if command_block is not None:
        return command_block
    saved = native_saved_decision_response(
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
    try:
        disposition, reuse, response = select_review_pause(
            store,
            harness=harness,
            facts=facts,
            workspace=workspace,
            identity=identity,
            deadline=deadline,
            claim_saved_approval=claim_saved_approval,
            claimed_saved_allow_hash=claimed_saved_allow_hash,
            claimed_approval_request_id=claimed_approval_request_id,
            saved=saved is not None,
            custom=custom is not None,
            verdict=native_result,
            payload=payload,
            relay_launch=launch,
            settle=native_review_settle,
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

    if response is not None:
        return response
    operation = _DISPATCH.get((disposition, reuse), "")
    selected = {"saved": saved, "custom": custom}.get(operation)
    if selected is not None:
        return deliver(selected, pause_action=disposition)
    if operation == "kept_for_retry":
        return kept_for_retry(harness, guard_home=guard_home, deadline=deadline)
    if operation == "review_reuse":
        rendered = native_render_cli(
            operation,
            harness,
            {"outcome": reuse, "verdict": dict(native_result)},
            guard_home=guard_home,
            deadline=deadline,
        )
        response = rendered[1] if rendered is not None and rendered[0] == "document" else None
        return deliver(
            response or fail_closed_pre_tool(harness, guard_home=guard_home, deadline=deadline),
            pause_action=disposition,
        )
    if operation == "containment":
        response = native_render_containment_review(harness, native_result, guard_home=guard_home, deadline=deadline)
        if response is not None:
            return response
        return fail_closed_pre_tool(harness, guard_home=guard_home, deadline=deadline)
    if operation not in ("package_then_queue", "queue"):
        return _policy_binding_failed(harness, guard_home, deadline)
    package_review = (
        native_package_review_response(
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
        if operation == "package_then_queue"
        else None
    )
    if package_review is not None and package_review.response is not None:
        return deliver(package_review.response, pause_action="package_response")
    # An Always allow on the queued review is saved under the install's package
    # key too, so the identical install in a linked worktree reuses it.
    package_approval = package_review.package_approval if package_review is not None else None
    approval_center_url = native_review_approval_center_url(store)
    # The queue call looks up the connector a non-recognition review waits on
    # and answers the agent with its setup text; the row keeps the native
    # reason as evidence.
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
        approval_center_url=approval_center_url,
        review_binding=identity,
        connector_candidate=facts["connector_candidate"],
        package_approval=package_approval,
        queue_stamp=queue_stamp,
        silent=None,
        respond={"native_review": {}},
    )
    if queued is None:
        return render_review_queue_failure(harness, guard_home=guard_home, deadline=deadline)
    # The queue call renders the paused review with the row it stored; a row
    # read back separately carries none.
    response = queued.pop("hook_response", None)
    if not isinstance(response, dict):
        response = render_pre_tool_review(
            harness,
            queued_review_verdict(native_result, queued, deadline),
            approval=queued,
            guard_home=guard_home,
            deadline=deadline,
        )
    return response


def _queue_input(**facts: object) -> dict[str, object]:
    """Apply the packaged resident wire projection before measuring the frame."""
    plan = offline_availability()["pre_tool"]["queue"]["input"]
    frame = {name: facts[name] for name in plan["copy"]}
    for name, (required, excluded, allowed) in plan["requires"].items():
        value = facts[required]
        eligible = allowed[int(isinstance(value, str) and bool(value.strip()))][int(facts[excluded] is not None)]
        frame[name] = facts[name] if eligible else None
    return {**plan["fixed"], **{k: dict(v) if isinstance(v, Mapping) else v for k, v in frame.items()}}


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
        review_input = native_review_input(
            harness,
            payload,
            _queue_input(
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
        # The resident looks up the connector a non-recognition review waits
        # on, builds the request from the query, decides its hint and queues it
        # in one store call. A waiting Codex hook's operation and resume
        # record, a prompted Claude review's permission notice, and a
        # connector-setup review's context are written with it.
        delivery = queue_delivery(harness, queue_stamp, deadline) if respond is not None else None
        # Older residents drop unlinked waits only on the facts wire.
        wait = None
        if delivery and delivery[0] == "live_wait":
            fields = offline_availability()["pre_tool"]["queue"]["live_wait_fields"]
            wait = {name: payload[key] for name, key in fields if key in payload}
            if wait:
                wait["workspace"] = review_input.get("workspace")
        claude_key = _claude_notice_key(store, deadline, delivery[1]) if delivery and delivery[0] == "notice" else None
        remaining_ms = None if deadline is None else max(0, int((deadline - time.monotonic()) * 1000))
        stored = queue(
            None,
            now,
            review_input=review_input,
            hint={"deadline_left_ms": remaining_ms},
            silent=silent,
            claude_key=claude_key,
            codex_live_wait=wait or None,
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
