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
from ..native_hook_adapter import NativeHookAdapterError
from ..native_hook_authority_state import hook_authority_integrity_key
from ..native_hook_edge import review_evidence_parts, review_payload_facts
from ..native_hook_render import (
    native_exact_command_block_response,
    native_render_cli,
    native_render_fail_closed_verdict,
    native_saved_decision_response,
)
from ..native_hook_review_binding import (
    admit_accepted_call,
    native_review_policy_binding,
    native_review_settle,
    relay_launch,
)
from ..native_hook_review_input import native_review_input
from ..native_hook_review_pause import NativeHookReviewPauseError, native_hook_review_pause
from ..native_package_review_plan import native_package_review_response
from ..store_approval_queries import hook_approval_center_url as native_review_approval_center_url
from .hook_fail_closed import (
    canonical_harness,
    fail_closed_pre_tool,
    render_pre_tool,
    render_pre_tool_review,
)

if TYPE_CHECKING:
    from ..store import GuardStore

_LOGGER = logging.getLogger(__name__)

_KEPT_FOR_RETRY_REASON = (
    "HOL Guard ran out of time on this attempt. Your Allow once is kept unused; retry the same action."
)
_KEPT_FOR_RETRY_REASON_CODE = "native_review_approval_kept_for_retry"


def kept_for_retry(harness: str, *, guard_home: Path, deadline: float | None) -> dict[str, object]:
    """Deny this attempt and say its unspent Allow once waits for the retry."""
    return fail_closed_pre_tool(
        harness,
        reason=_KEPT_FOR_RETRY_REASON,
        reason_code=_KEPT_FOR_RETRY_REASON_CODE,
        guard_home=guard_home,
        deadline=deadline,
    )


def _policy_binding_failed(harness: str, native_result: Mapping[str, object], guard_home: Path) -> dict[str, object]:
    failed = dict(native_result)
    failed.update(
        decision="deny",
        minimum_action="block",
        policy_action="block",
        reason_code="native_review_policy_binding_invalid",
        reason="HOL Guard could not bind this review to its native policy.",
    )
    rendered = native_render_fail_closed_verdict(harness, failed, guard_home=guard_home)
    if rendered is not None:
        return rendered
    return fail_closed_pre_tool(
        harness,
        reason=str(failed["reason"]),
        reason_code=str(failed["reason_code"]),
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
    local_cli_rule_blocked: bool = False,
    review_evidence: Mapping[str, object] | None = None,
    exact_command_block: object = None,
) -> dict[str, object]:
    """Answer a native review from the edge's custom extension rule and review evidence."""
    launch = relay_launch(workspace, home_dir, final=claim_saved_approval or claimed_saved_allow_hash is not None)
    # Custom-extension and saved exact-action blocks win over any allow or pending once approval.
    custom_value = None if local_cli_rule is None else local_cli_rule.get("harness_response")
    custom = custom_value if isinstance(custom_value, dict) else None
    if local_cli_rule_blocked:
        return custom or _policy_binding_failed(harness, native_result, guard_home)
    # A custom block denies whatever the policy binding holds, so it settles
    # before the binding is checked. The edge answered the receipt's policy
    # binding, the retry binding and the exact-action token in the same round
    # trip; the saved-decision lookup and the queued request bind that one
    # token. Missing evidence fails closed.
    evidence = review_evidence_parts(review_evidence)
    facts = review_payload_facts(review_evidence)
    if evidence is None or facts is None:
        _LOGGER.warning("Native review for %s arrived without the edge's review evidence", harness)
        return _policy_binding_failed(harness, native_result, guard_home)
    valid, identity, exact_token, once_only_reason = evidence
    if not valid:
        return _policy_binding_failed(harness, native_result, guard_home)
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
    # The Keep blocked check, a claimed once-approval and the approve-once
    # spend run in one resident call. A retry already past its hook deadline
    # cannot deliver an allow before the harness gives up on it, so it only
    # looks: an unspent Allow once stays for the next retry instead of being
    # spent on an answer nobody reads.
    remaining = None if deadline is None else deadline - time.monotonic()
    peek = remaining is not None and remaining <= 0 and claim_saved_approval and claimed_saved_allow_hash is None
    # A spend that the store only reaches after the deadline is a peek too. A
    # claimed retry always carries the time, past or not: the resident's
    # claimed settle makes the same check before it claims. The wall clock is
    # read before a fresh monotonic sample, so a pause after `remaining` was
    # taken can only move the answer-by time earlier, never past the deadline.
    spend_before_ms = (
        None
        if deadline is None or peek or not claim_saved_approval
        else int((time.time() + (deadline - time.monotonic())) * 1000)
    )
    # Peek without spending so the resident can choose reuse before any
    # state-changing settle, containment response, package settlement, or
    # queue write. The real settle runs only after the selected action returns.
    reuse_hint = native_review_settle(
        store,
        harness=harness,
        tool_name=facts["tool_name"],
        artifact_id=facts["artifact_id"],
        launch_target=facts["launch_target"],
        workspace=workspace,
        identity=identity,
        spend=False,
        claimed_saved_allow_hash=claimed_saved_allow_hash,
        claimed_approval_request_id=claimed_approval_request_id,
        peek=True,
        spend_before_ms=None,
    )
    # Once the deadline is gone, a pending peek is the only safe answer. The
    # plan transport cannot start a new resident call after the hook expired,
    # and the approval must remain unused for the retry.
    if reuse_hint == "pending" and remaining is not None and remaining <= 0:
        if saved is not None and claimed_saved_allow_hash is not None:
            return saved
        if saved is not None:
            return admit_accepted_call(
                store,
                harness=harness,
                payload=payload,
                response=saved,
                pause_action="saved_decision",
                relay_launch=launch,
            )
        if custom is not None:
            return admit_accepted_call(
                store,
                harness=harness,
                payload=payload,
                response=custom,
                pause_action="custom_response",
                relay_launch=launch,
            )
        return kept_for_retry(harness, guard_home=guard_home, deadline=deadline)
    package_candidate = facts["package_review_reason"] is not None
    try:
        disposition = native_hook_review_pause(
            {
                "custom_blocked": False,
                "policy_binding_valid": True,
                "exact_command_blocked": command_block is not None,
                "saved_decision": saved is not None,
                "custom_response": custom is not None,
                "reuse": reuse_hint,
                "containment_receipt_only": facts["receipt_only"],
                "package_response": package_candidate,
                "retry_peek": peek and reuse_hint is not None,
            },
            guard_home=guard_home,
            deadline=deadline,
        )
    except NativeHookReviewPauseError:
        return _policy_binding_failed(harness, native_result, guard_home)
    if disposition == "exact_command_block" and command_block is not None:
        return command_block
    if disposition == "exact_command_block":
        return _policy_binding_failed(harness, native_result, guard_home)
    if disposition == "saved_decision" and saved is not None:
        # A claimed saved approval must be spent before its witness is
        # admitted. The worker settles that claim after this function returns.
        # Recording here would let an ungranted retry publish an accepted
        # admission before the resident rejects the claim.
        if claimed_saved_allow_hash is not None:
            return saved
        return admit_accepted_call(
            store,
            harness=harness,
            payload=payload,
            response=saved,
            pause_action="saved_decision",
            relay_launch=launch,
        )
    if disposition == "saved_decision":
        return _policy_binding_failed(harness, native_result, guard_home)
    if disposition == "custom_response" and custom is not None:
        return admit_accepted_call(
            store,
            harness=harness,
            payload=payload,
            response=custom,
            pause_action="custom_response",
            relay_launch=launch,
        )
    if disposition == "custom_response":
        return _policy_binding_failed(harness, native_result, guard_home)
    if disposition == "retry":
        return kept_for_retry(harness, guard_home=guard_home, deadline=deadline)
    if disposition not in {"reuse", "containment", "package_response", "queue"}:
        return _policy_binding_failed(harness, native_result, guard_home)
    if disposition == "containment" and not facts["receipt_only"]:
        return _policy_binding_failed(harness, native_result, guard_home)
    if facts["receipt_only"] and disposition not in {"reuse", "containment"}:
        return _policy_binding_failed(harness, native_result, guard_home)
    if disposition == "reuse":
        reuse = native_review_settle(
            store,
            harness=harness,
            tool_name=facts["tool_name"],
            artifact_id=facts["artifact_id"],
            launch_target=facts["launch_target"],
            workspace=workspace,
            identity=identity,
            spend=claim_saved_approval and not peek,
            claimed_saved_allow_hash=claimed_saved_allow_hash,
            claimed_approval_request_id=claimed_approval_request_id,
            peek=peek,
            spend_before_ms=spend_before_ms,
        )
        if reuse is None:
            # A concurrent retry may win the approval after the peek. Re-plan
            # from the fresh state so containment, package, and queue paths are
            # never skipped by the stale reuse disposition.
            try:
                disposition = native_hook_review_pause(
                    {
                        "custom_blocked": False,
                        "policy_binding_valid": True,
                        "exact_command_blocked": command_block is not None,
                        "saved_decision": saved is not None,
                        "custom_response": custom is not None,
                        "reuse": None,
                        "containment_receipt_only": facts["receipt_only"],
                        "package_response": package_candidate,
                        "retry_peek": False,
                    },
                    guard_home=guard_home,
                    deadline=deadline,
                )
            except NativeHookReviewPauseError:
                return _policy_binding_failed(harness, native_result, guard_home)
            if disposition == "exact_command_block" and command_block is not None:
                return command_block
            if disposition == "exact_command_block":
                return _policy_binding_failed(harness, native_result, guard_home)
            if disposition == "saved_decision" and saved is not None and claimed_saved_allow_hash is not None:
                return saved
            if disposition == "saved_decision" and saved is not None:
                return admit_accepted_call(
                    store,
                    harness=harness,
                    payload=payload,
                    response=saved,
                    pause_action="saved_decision",
                    relay_launch=launch,
                )
            if disposition == "saved_decision":
                return _policy_binding_failed(harness, native_result, guard_home)
            if disposition == "custom_response" and custom is not None:
                return admit_accepted_call(
                    store,
                    harness=harness,
                    payload=payload,
                    response=custom,
                    pause_action="custom_response",
                    relay_launch=launch,
                )
            if disposition == "custom_response":
                return _policy_binding_failed(harness, native_result, guard_home)
            if disposition == "retry":
                return kept_for_retry(harness, guard_home=guard_home, deadline=deadline)
            if disposition not in {"reuse", "containment", "package_response", "queue"}:
                return _policy_binding_failed(harness, native_result, guard_home)
            if disposition == "containment" and not facts["receipt_only"]:
                return _policy_binding_failed(harness, native_result, guard_home)
            if facts["receipt_only"] and disposition not in {"reuse", "containment"}:
                return _policy_binding_failed(harness, native_result, guard_home)
    else:
        reuse = None
    if reuse == "pending":
        return kept_for_retry(harness, guard_home=guard_home, deadline=deadline)
    if reuse is not None:
        rendered = native_render_cli(
            "review_reuse",
            harness,
            {"outcome": reuse, "verdict": dict(native_result)},
            guard_home=guard_home,
            deadline=deadline,
        )
        response = rendered[1] if rendered is not None and rendered[0] == "document" else None
        return admit_accepted_call(
            store,
            harness=harness,
            payload=payload,
            response=response or fail_closed_pre_tool(harness, guard_home=guard_home, deadline=deadline),
            pause_action="reuse",
            relay_launch=launch,
        )
    if disposition == "containment":
        # The contained sink asks only for the receipt its run must carry. It
        # never prompts, and a review answer is either re-asked as the issued
        # call or refused, so a row queued here is one nobody can act on.
        # Unqueued, the harness rendering of a review is a plain block with no
        # approval to wait on, which the sink would refuse outright, so the
        # answer keeps naming the review the verdict asked for.
        rendered = render_pre_tool(harness, native_result, guard_home=guard_home, deadline=deadline)
        if native_result.get("policy_action") == "review" and rendered.get("decision") != "allow":
            return {**rendered, "policy_action": "review"}
        return rendered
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
        if disposition == "package_response"
        else None
    )
    if package_review is not None and package_review.response is not None:
        return admit_accepted_call(
            store,
            harness=harness,
            payload=payload,
            response=package_review.response,
            pause_action="package_response",
            relay_launch=launch,
        )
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
        policy_binding_verified=True,
        claude_notice=canonical_harness(harness) == "claude-code",
        codex_live_wait_payload=payload if canonical_harness(harness) == "codex" else None,
        silent=None,
        respond={"native_review": {}},
    )
    if queued is None:
        failed = dict(native_result)
        failed["decision"] = "deny"
        failed["minimum_action"] = "block"
        failed["policy_action"] = "block"
        failed["reason_code"] = "native_review_queue_failed"
        failed["reason"] = "HOL Guard could not record this review for approval."
        return render_pre_tool(harness, failed, guard_home=guard_home, deadline=deadline)
    # The queue call renders the paused review with the row it stored; a row
    # read back separately carries none.
    response = queued.pop("hook_response", None)
    if not isinstance(response, dict):
        setup_reason = _connector_setup(queued).get("setup_reason")
        response = render_pre_tool_review(
            harness,
            native_result if not isinstance(setup_reason, str) else {**native_result, "reason": setup_reason},
            approval=queued,
            guard_home=guard_home,
            deadline=deadline,
        )
    return response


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
    claude_notice: bool = False,
    policy_binding_verified: bool = False,
    codex_live_wait_payload: Mapping[str, object] | None = None,
    silent: bool | None = None,
    respond: dict[str, object] | None = None,
) -> dict[str, object] | None:
    if not policy_binding_verified:
        try:
            native_review_policy_binding(
                harness=harness,
                native_result=native_result,
                verified_receipt=native_receipt,
                guard_home=guard_home,
                deadline=deadline,
            )
        except ValueError:
            return None
    queue = getattr(store, "queue_native_review_pause_effect", None)
    if not callable(queue):
        queue = getattr(store, "queue_native_review", None)
    if not callable(queue):
        return None
    review = {
        "result": dict(native_result),
        "native_receipt": dict(native_receipt) if native_receipt is not None else None,
        # The authenticated resident store call owns the approval-row id.
        # Older residents reject the missing identifier and the hook fails
        # closed instead of queuing an unbound review.
        "request_id": None,
        "approval_center_url": (
            native_review_approval_center_url(store) if approval_center_url is None else approval_center_url
        ),
        "guard_home": str(guard_home),
        "review_binding": review_binding,
        "exact_token": exact_token,
        "once_only_reason": once_only_reason,
        # A connector the queue call finds groups the row under its setup.
        "queue_group_id": None,
        # The resident queues a prepared Bash review only as the reply the
        # native Bash owner prepared, with the receipt's policy binding.
        "bound_bash": None if bound_bash is None else dict(bound_bash),
        # The package key an Always allow on this review is also saved under.
        "package_approval": None if package_approval is None or exact_token is None else dict(package_approval),
    }
    try:
        review_input = native_review_input(
            harness,
            payload,
            review,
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
        claude_key = _claude_notice_key(store, deadline) if claude_notice else None
        remaining_ms = None if deadline is None else max(0, int((deadline - time.monotonic()) * 1000))
        stored = queue(
            None,
            now,
            review_input=review_input,
            hint={"deadline_left_ms": remaining_ms},
            silent=silent,
            claude_key=claude_key,
            codex_live_wait_payload=codex_live_wait_payload,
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


def _connector_setup(queued: object) -> Mapping[str, object]:
    """The connector the queue call found for the review, or nothing."""
    setup = queued.get("connector_setup") if isinstance(queued, dict) else None
    return cast(Mapping[str, object], setup) if isinstance(setup, dict) else {}


def _claude_notice_key(store: object, deadline: float | None) -> dict[str, str] | None:
    """The integrity key a prompted Claude review's notice is signed with, or ``None``.

    The notice is best effort, as the retired Python notice was: without an
    integrity key, or once reading it leaves too little of the hook deadline
    for the queue write, the review still queues and the hook falls back to
    its ordinary prompt. The key goes in the store request's top-level
    ``integrity_key_b64`` and ``integrity_key_id`` args, which the request
    digest never covers.
    """

    if not _notice_time_left(deadline):
        return None
    key = hook_authority_integrity_key(cast("GuardStore", store), create_key=True)
    if key is None or not _notice_time_left(deadline):
        return None
    return key


# Below this much of the hook deadline the notice is dropped, so the key read
# never costs the review its queue write.
_NOTICE_DEADLINE_MARGIN_SECONDS = 1.0


def _notice_time_left(deadline: float | None) -> bool:
    return deadline is None or deadline - time.monotonic() > _NOTICE_DEADLINE_MARGIN_SECONDS


__all__ = [
    "pause_native_pre_tool_for_approval",
    "queue_native_pre_tool_review",
]
