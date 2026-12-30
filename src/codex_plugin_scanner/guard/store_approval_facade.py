"""GuardStore domain mixin extracted from store.py."""

# pyright: reportAttributeAccessIssue=false, reportUndefinedVariable=false

from __future__ import annotations

import logging
import os
import sqlite3

# ruff: noqa: F403,F405
from .native_approval_queue_identity import UNAVAILABLE as APPROVAL_QUEUE_IDENTITY_UNAVAILABLE
from .native_approval_queue_identity import ApprovalQueueIdentityUnavailableError
from .native_consumer_artifact_project import NativeConsumerProjectError
from .native_guard_store import NativeGuardStoreUnavailable
from .native_signal_projection import NativeSignalProjectionUnavailableError
from .store_approval_queries import _with_approval_hints
from .store_base import *

_LOGGER = logging.getLogger(__name__)


class StoreApprovalsMixin:
    @staticmethod
    def _pause_effect_args(action: str, method: str, args: Mapping[str, object]) -> dict[str, object]:
        effect: dict[str, object] = {"action": action, "method": method, "args": dict(args)}
        if action == "queue" and (method == "queue_bound_bash_review" or args.get("respond") == {"native_review": {}}):
            effect["hook_reply"] = "v1"
        return effect

    def native_review_pause_effect(
        self,
        *,
        action: str,
        method: str,
        args: Mapping[str, object],
    ) -> object:
        """Run one selected pause effect through the resident store bridge."""

        return self._native_store_call(
            "hook_review_pause_effect",
            self._pause_effect_args(action, method, args),
        )

    def settle_native_review_reuse(self, **identity: object) -> object:
        return self._native_store_call("settle_native_review_reuse", identity)

    def record_native_admitted_call(self, *, harness: str, payload: object, now: str) -> object:
        # The resident derives the call's witness key; see native_admitted_call.rs.
        return self._native_store_call(
            "record_native_admitted_call", {"harness": harness, "payload": payload, "now": now}
        )

    def record_native_review_admission(self, **evidence: object) -> object:
        return self._native_store_call("record_native_review_admission", evidence)

    def consume_native_review_approval(
        self,
        *,
        harness: str,
        artifact_id: str,
        artifact_name: str,
        artifact_hash: str,
        launch_target: str,
        workspace: str | None,
        now: str,
    ) -> bool:
        # The resident owns the identity grammar, the latest-decision rule, the
        # five-minute window and the single spend; an unavailable resident
        # raises a sqlite error, which the caller treats as no reuse.
        return bool(
            self._native_store_call(
                "consume_native_review_approval",
                {
                    "harness": harness,
                    "artifact_id": artifact_id,
                    "artifact_name": artifact_name,
                    "artifact_hash": artifact_hash,
                    "launch_target": launch_target,
                    "workspace": workspace,
                    "now": now,
                },
            )
        )

    def add_approval_request(self, request: GuardApprovalRequest, now: str, *, prompt_shown: bool | None = None) -> str:
        # The resident backfills legacy queue rows, derives the canonical
        # surfaces and queue identity, deduplicates and binds the outbox event
        # in one transaction. With ``prompt_shown`` set, a newly queued request
        # also gets its ``approval.created`` (and, when prompted,
        # ``ask_once_shown``) event there. Its silence keeps the projection
        # owner's error.
        return self._queue_approval_request(
            "add_approval_request", {"request": request.to_dict(), "now": now, "prompt_shown": prompt_shown}
        )

    def queue_native_review(
        self,
        review: dict[str, object] | None,
        now: str,
        *,
        review_input: dict[str, object] | None = None,
        hint: dict[str, object] | None = None,
        silent: bool | None = False,
        claude_key: dict[str, str] | None = None,
        codex_live_wait: dict[str, object] | None = None,
        codex_live_wait_payload: Mapping[str, object] | None = None,
        respond: dict[str, object] | None = None,
        connector_lookup: dict[str, object] | None = None,
        bound_bash: bool = False,
        _pause_effect: bool = False,
    ) -> dict[str, object] | None:
        """Queue a paused native review and answer the row it was stored as.

        Hooks pass raw facts in ``review_input``. The resident builds the
        review query and approval request, then queues and reads the row in
        one transaction. Older callers can supply a prepared query in
        ``review``. A row the resident could not read is read separately.

        ``hint`` carries the hook's remaining time in milliseconds, or a null
        deadline for the resident's default budget. The resident reserves
        time for the write before deciding the review's extension or connector
        setup hint. A null ``hint`` skips hint computation.

        ``silent`` queues a review the agent never sees: its
        ``approval.created`` event is written in the same transaction, best
        effort, without marking a prompt as shown. ``claude_key`` is the
        integrity key a prompted Claude review's permission notice is signed
        with, also best effort; it rides in the top-level args the request
        digest leaves out.

        ``codex_live_wait`` names the waiting Codex bridge (``process``,
        ``timeout_seconds`` and ``workspace``). The resident proves it live,
        builds its wait, links the operation before the request and seeds its
        resume record after it, in the same write. A bridge that is not live
        (``not_live``), or a wait the resident could not link or seed, leaves
        the request a manual retry.

        ``codex_live_wait_payload`` is the raw hook payload used by the native
        fallback to derive those facts. Rust removes it before the store write
        and applies the same validation as the direct hook lane.

        ``respond`` asks for the hook response with the row: ``paused_review``
        or ``silent_review_block`` (the block's ``ask`` and ``home_dir``). The
        resident renders it once the row is stored and the row carries it as
        ``hook_response``. A row read back separately carries none, and the
        hook renders it itself.

        The resident derives a connector launch from ``review_input`` and the
        caller's environment. Existing callers may still supply a prepared
        ``connector_lookup``. A match groups the review under the connector,
        stores its setup context, and returns its wording in ``connector_setup``.

        ``bound_bash`` queues a prepared native Bash review, whose query
        carries the whole prepared reply: the resident queues it only when it
        is the reply the native Bash owner prepared and the receipt holds its
        policy binding. An older resident without the method refuses it.
        """
        args: dict[str, object] = {
            "hint": hint,
            "now": now,
            "claude_notice": claude_key is not None,
        }
        if review is not None:
            args["review"] = review
        elif review_input is not None:
            args["review_input"] = review_input
        else:
            raise NativeSignalProjectionUnavailableError("native_guard_store_review_query_missing")
        if silent is not None:
            args["silent"] = silent
        if claude_key is not None:
            args["integrity_key_b64"] = claude_key["integrity_key_b64"]
            args["integrity_key_id"] = claude_key["integrity_key_id"]
        if codex_live_wait is not None:
            args["codex_live_wait_facts"] = codex_live_wait
        if codex_live_wait_payload is not None:
            args["codex_live_wait_payload"] = dict(codex_live_wait_payload)
        if respond is not None:
            args["respond"] = respond
        if connector_lookup is not None:
            args["connector_lookup"] = connector_lookup
        try:
            # `Path.resolve` of a relative config path starts from this process's directory.
            cwd: str | None = os.getcwd()
        except OSError:
            cwd = None
        method = "queue_bound_bash_review" if bound_bash else "queue_native_review"
        queue_args = {**args, "return_row": True, "cwd": cwd}
        if _pause_effect:
            try:
                queued = self.native_review_pause_effect(action="queue", method=method, args=queue_args)
            except (NativeGuardStoreUnavailable, NativeSignalProjectionUnavailableError) as error:
                reason = getattr(error, "reason", str(error))
                if reason != "native_guard_store_method_unknown":
                    if isinstance(error, NativeGuardStoreUnavailable):
                        raise NativeSignalProjectionUnavailableError(reason) from error
                    raise
                queued = self._native_queue_call(method, queue_args)
            except ValueError as error:
                if str(error) == APPROVAL_QUEUE_IDENTITY_UNAVAILABLE:
                    raise ApprovalQueueIdentityUnavailableError(reason="rejected") from error
                raise
        else:
            queued = self._native_queue_call(method, queue_args)
        if not isinstance(queued, dict) or not isinstance(queued.get("request_id"), str) or not queued["request_id"]:
            raise NativeSignalProjectionUnavailableError("native_guard_store_approval_request_invalid")
        if queued.get("event_error") is not None:
            _LOGGER.warning("Silent review inbox row saved without approval.created (%s)", queued["event_error"])
        if queued.get("connector_context_error") is not None:
            _LOGGER.warning("Connector setup context not recorded (%s)", queued["connector_context_error"])
        if codex_live_wait is not None and queued.get("live_wait") not in {"seeded", "not_live"}:
            _LOGGER.warning("Codex live wait not resumable for %s (%s)", queued["request_id"], queued.get("live_wait"))
        if _pause_effect and "hook_reply" in queued:
            reply = queued["hook_reply"]
            if not isinstance(reply, dict) or reply.get("request_id") != queued["request_id"]:
                return None
            return reply
        setup = queued.get("connector_setup")
        if "row" not in queued:
            read_back = self._read_back_queued_request(queued["request_id"])
            if read_back is not None and isinstance(setup, dict):
                read_back["connector_setup"] = setup
            return read_back
        row = queued["row"]
        if not isinstance(row, dict):
            return None
        hinted = _with_approval_hints([row], self.guard_home)[0]
        response = queued.get("response")
        if isinstance(response, dict):
            hinted["hook_response"] = response
        if isinstance(setup, dict):
            hinted["connector_setup"] = setup
        return hinted

    def queue_native_review_pause_effect(
        self,
        review: dict[str, object] | None,
        now: str,
        *,
        review_input: dict[str, object] | None = None,
        hint: dict[str, object] | None = None,
        silent: bool | None = False,
        claude_key: dict[str, str] | None = None,
        codex_live_wait: dict[str, object] | None = None,
        codex_live_wait_payload: Mapping[str, object] | None = None,
        respond: dict[str, object] | None = None,
        connector_lookup: dict[str, object] | None = None,
        bound_bash: bool = False,
    ) -> dict[str, object] | None:
        """Queue a selected pause effect through the resident store bridge."""

        return self.queue_native_review(
            review,
            now,
            review_input=review_input,
            hint=hint,
            silent=silent,
            claude_key=claude_key,
            codex_live_wait=codex_live_wait,
            codex_live_wait_payload=codex_live_wait_payload,
            respond=respond,
            connector_lookup=connector_lookup,
            bound_bash=bound_bash,
            _pause_effect=True,
        )

    def _read_back_queued_request(self, request_id: str) -> dict[str, object] | None:
        # The write has committed. A failed read answers no row rather than
        # an error a caller could take for a failed write and queue again.
        try:
            return self.get_approval_request(request_id)
        except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
            return None

    def _queue_approval_request(self, method: str, args: dict[str, object]) -> str:
        request_id = self._native_queue_call(method, args)
        if not isinstance(request_id, str) or not request_id:
            raise NativeSignalProjectionUnavailableError("native_guard_store_approval_request_invalid")
        return request_id

    def _native_queue_call(self, method: str, args: dict[str, object]) -> object:
        try:
            return self._native_store_call(method, args)
        except NativeGuardStoreUnavailable as error:
            raise NativeSignalProjectionUnavailableError(error.reason) from error
        except ValueError as error:
            if str(error) == APPROVAL_QUEUE_IDENTITY_UNAVAILABLE:
                raise ApprovalQueueIdentityUnavailableError(reason="rejected") from error
            raise

    def queue_blocked_approvals(self, args: dict[str, object]) -> tuple[list[dict[str, object]], Exception | None]:
        # The resident writes one request per reviewable item, each under its
        # own savepoint, and answers the queued notices plus the error that
        # stopped the loop; the earlier requests stay queued.
        try:
            reply = self._native_store_call("queue_blocked_approvals", args)
        except NativeGuardStoreUnavailable as error:
            raise NativeSignalProjectionUnavailableError(error.reason) from error
        queued = reply.get("queued") if isinstance(reply, dict) else None
        if not isinstance(queued, list):
            raise NativeSignalProjectionUnavailableError("native_guard_store_approval_request_invalid")
        error = reply.get("error")
        if not isinstance(error, dict):
            return queued, None
        kind, message = error.get("type"), str(error.get("message"))
        if kind == "value" and message == APPROVAL_QUEUE_IDENTITY_UNAVAILABLE:
            return queued, ApprovalQueueIdentityUnavailableError(reason="rejected")
        failures: dict[object, type[Exception]] = {
            "value": ValueError,
            "consumer": NativeConsumerProjectError,
            "integrity": sqlite3.IntegrityError,
            "os": OSError,
        }
        return queued, failures.get(kind, RuntimeError)(message)

    def resolve_harness_native_approval_request(
        self,
        request_id: str,
        *,
        reason: str | None,
        resolved_at: str,
        expected_harness: str,
        expected_artifact_id: str | None = None,
        expected_artifact_hash: str | None = None,
    ) -> bool:
        """Close an inbox request after a verified harness-native Accept.

        Cursor (and similar) native prompts are the user's approval. Requiring
        the local approval-gate password/MFA a second time left the request
        inbox pending after Accept. This path is artifact-scoped allow-only.
        """

        return self._native_approval_read(
            "resolve_harness_native_approval_request",
            {
                "request_id": request_id,
                "reason": reason,
                "resolved_at": resolved_at,
                "expected_harness": expected_harness,
                "expected_artifact_id": expected_artifact_id,
                "expected_artifact_hash": expected_artifact_hash,
            },
        )

    def resolve_approval_request(
        self,
        request_id: str,
        *,
        resolution_action: str,
        resolution_scope: str,
        reason: str | None,
        resolved_at: str,
        approval_gate_grant: ApprovalGateGrant | None = None,
    ) -> None:
        require_request_resolution(
            self.guard_home,
            resolution_action=resolution_action,
            resolution_scope=resolution_scope,
            approval_gate_grant=approval_gate_grant,
            now=resolved_at,
        )
        self._native_approval_read(
            "resolve_approval_request",
            {
                "request_id": request_id,
                "resolution_action": resolution_action,
                "resolution_scope": resolution_scope,
                "reason": reason,
                "resolved_at": resolved_at,
            },
        )

    def resolve_one_request_only(
        self,
        request_id: str,
        *,
        resolution_action: str,
        resolution_scope: str,
        reason: str | None,
        resolved_at: str,
        approval_gate_grant: ApprovalGateGrant | None = None,
    ) -> bool:
        require_request_resolution(
            self.guard_home,
            resolution_action=resolution_action,
            resolution_scope=resolution_scope,
            approval_gate_grant=approval_gate_grant,
            now=resolved_at,
        )
        return self._native_approval_read(
            "resolve_one_request_only",
            {
                "request_id": request_id,
                "resolution_action": resolution_action,
                "resolution_scope": resolution_scope,
                "reason": reason,
                "resolved_at": resolved_at,
            },
        )

    def resolve_matching_duplicate_requests(
        self,
        *,
        queue_group_id: str | None,
        request_id: str,
        resolution_action: str,
        resolution_scope: str,
        reason: str | None,
        resolved_at: str,
        approval_gate_grant: ApprovalGateGrant | None = None,
    ) -> list[str]:
        require_request_resolution(
            self.guard_home,
            resolution_action=resolution_action,
            resolution_scope=resolution_scope,
            approval_gate_grant=approval_gate_grant,
            now=resolved_at,
        )
        return self._native_approval_read(
            "resolve_matching_duplicate_requests",
            {
                "queue_group_id": queue_group_id,
                "request_id": request_id,
                "resolution_action": resolution_action,
                "resolution_scope": resolution_scope,
                "reason": reason,
                "resolved_at": resolved_at,
            },
        )

    def resolve_request_with_queue_result(
        self,
        request_id: str,
        *,
        resolution_action: str,
        resolution_scope: str,
        reason: str | None,
        resolved_at: str,
        approval_gate_grant: ApprovalGateGrant | None = None,
    ) -> dict[str, object]:
        require_request_resolution(
            self.guard_home,
            resolution_action=resolution_action,
            resolution_scope=resolution_scope,
            approval_gate_grant=approval_gate_grant,
            now=resolved_at,
        )
        return self._native_approval_read(
            "resolve_request_with_queue_result",
            {
                "request_id": request_id,
                "resolution_action": resolution_action,
                "resolution_scope": resolution_scope,
                "reason": reason,
                "resolved_at": resolved_at,
            },
        )

    def resolve_matching_approval_requests(
        self,
        *,
        harness: str | None,
        scope: str,
        artifact_id: str | None,
        workspace: str | None,
        publisher: str | None,
        resolution_action: str,
        resolution_scope: str,
        reason: str | None,
        resolved_at: str,
        approval_gate_grant: ApprovalGateGrant | None = None,
        artifact_hash: str | None = None,
    ) -> list[str]:
        require_request_resolution(
            self.guard_home,
            resolution_action=resolution_action,
            resolution_scope=resolution_scope,
            approval_gate_grant=approval_gate_grant,
            now=resolved_at,
        )
        return self._native_approval_read(
            "resolve_matching_approval_requests",
            {
                "harness": harness,
                "scope": scope,
                "artifact_id": artifact_id,
                "artifact_hash": artifact_hash,
                "workspace": workspace,
                "publisher": publisher,
                "resolution_action": resolution_action,
                "resolution_scope": resolution_scope,
                "reason": reason,
                "resolved_at": resolved_at,
            },
        )
