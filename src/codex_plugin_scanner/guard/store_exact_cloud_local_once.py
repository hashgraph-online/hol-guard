"""Request-bound persistence access for purpose-separated exact Cloud grants."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any, Protocol

from .native_guard_store import GUARD_STORE_MAX_REQUEST_BYTES, NativeGuardStoreUnavailable
from .native_policy_snapshot_constants import NativePolicySnapshotError
from .native_store_policy import encode_key
from .project_identity import _process_directory

_LOOKUP_KEY_FIELDS = ("integrity_key_b64", "local_once_integrity_key_b64")
# The resident has no published evidence to read; the caller must send it.
_EVIDENCE_REQUIRED = "codex_live_evidence_required"
_NATIVE_EVIDENCE_REQUIRED = "native_guard_store_codex_live_evidence_required"
_MAX_FRESH_REVIEW_JSON_BYTES = 240 * 1024


class _NativeStoreOwner(Protocol):
    @property
    def guard_home(self) -> Path: ...

    def _native_store_call(self, method: str, args: Mapping[str, object]) -> Any: ...

    def _policy_integrity_secret_material(self, *, create: bool) -> tuple[bytes | None, str | None]: ...

    def _provision_resident_verifier(self, key: bytes | None = None) -> None: ...

    policy_lookup_evidence: Callable[..., Any]

    policy_decision_lookup_request: Callable[..., dict[str, object]]


class _LiveReviewOwner(_NativeStoreOwner, Protocol):
    def get_approval_request(self, request_id: str) -> dict[str, object] | None: ...

    def get_request_resume(self, request_id: str) -> dict[str, object] | None: ...


class StoreExactCloudLocalOnceMixin:
    def prepare_codex_live_decision(
        self: _NativeStoreOwner, *, request_id: str, now: str, live_input: Mapping[str, object] | None = None
    ) -> dict[str, object] | None:
        """Read the resident's bound review facts, including its authority check."""
        args: dict[str, object] = {
            "request_id": request_id,
            "now": now,
            "cwd": _process_directory(),
            "precheck_projection": True,
        }
        if live_input is not None:
            args["live_input"] = dict(live_input)
        try:
            result = self._native_store_call("prepare_codex_live_decision", args)
        except NativeGuardStoreUnavailable as error:
            if error.reason in {_NATIVE_EVIDENCE_REQUIRED, "native_guard_store_method_unknown"}:
                return None
            raise
        if not isinstance(result, dict) or not isinstance(result.get("authority_resolved"), bool):
            raise NativeGuardStoreUnavailable("The native Codex decision preparation reply was invalid.")
        return result

    def codex_live_allow_authority(
        self: _NativeStoreOwner, request: Mapping[str, object], *, now: str
    ) -> dict[str, object] | None:
        decision, _ = _live_lookup(self, request, now=now, project=False)
        return decision

    def prepare_codex_live_fallback(self: _LiveReviewOwner, request_id: str, *, now: str) -> dict[str, object]:
        # Keep the retryable read ahead of any audit-producing RPC. A block
        # goes straight to settlement even when the lookup transport is down.
        request = self.get_approval_request(request_id)
        if not request or request.get("request_id") != request_id:
            raise NativeGuardStoreUnavailable("Missing or mismatched live review request.")
        if request.get("resolution_action") != "allow":
            return {"authority_resolved": False, "precheck": None}
        decision, projection = _live_lookup(self, request, now=now, project=True)
        if projection is not None:
            return projection
        # Older residents return the decision alone. Do not repeat the lookup.
        return {
            "request": request,
            "previous": self.get_request_resume(request_id),
            "authority_resolved": decision is not None,
        }

    def complete_codex_live_decision(
        self: _NativeStoreOwner,
        request: Mapping[str, object] | str,
        *,
        now: str,
        fresh_allow_authorized: bool = False,
        fresh_review: Mapping[str, object] | None = None,
        review_admission: Mapping[str, object] | None = None,
        original_review_input: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        # The resident checks the decision, replays a recorded resume, reads
        # an allow's exact authority on the evidence the daemon published,
        # spends it and records the waiting hook's continuation. Only when it
        # cannot read that evidence does this gather it and ask again, so a
        # replay never reads the policy store or the keyring.
        request_id = request if isinstance(request, str) else request["request_id"]
        args: dict[str, object] = {
            "request_id": request_id,
            "now": now,
            "cwd": _process_directory(),
            "native_evidence": True,
        }
        review_json: str | None = None
        if review_admission is not None:
            with suppress(TypeError, ValueError, RecursionError):
                review_json = json.dumps(dict(review_admission), sort_keys=True, separators=(",", ":"), allow_nan=False)

        # Only explicit legacy boolean callers supply a witness that does not
        # need to be checked against a fresh reply. Older peers can ignore the
        # fresh-only argument and leave admission to the route's fallback.
        legacy_admission = fresh_review is None
        fresh_review_json: str | None = None
        if fresh_review is not None:
            with suppress(TypeError, ValueError, RecursionError):
                candidate = json.dumps(dict(fresh_review), sort_keys=True, separators=(",", ":"), allow_nan=False)
                if len(candidate) <= _MAX_FRESH_REVIEW_JSON_BYTES:
                    fresh_review_json = candidate

        def call(method: str, verdict: dict[str, object]) -> object:
            call_args = {**args, **verdict}
            if method == "complete_codex_live_review" and original_review_input is not None:
                candidate = {**call_args, "original_review_input": dict(original_review_input)}
                with suppress(TypeError, ValueError, RecursionError):
                    if len(json.dumps(candidate, allow_nan=False)) < GUARD_STORE_MAX_REQUEST_BYTES - 64 * 1024:
                        call_args = candidate
            admission_field = None
            if legacy_admission:
                admission_field = "review_admission_json"
            elif method == "complete_codex_live_review":
                admission_field = "fresh_review_admission_json"
            if review_json is not None and admission_field is not None and "original_review_input" not in call_args:
                candidate = {**call_args, admission_field: review_json}
                # Leave room for the store envelope. Older residents and large
                # witnesses can still take the independent admission call.
                if len(json.dumps(candidate)) < GUARD_STORE_MAX_REQUEST_BYTES - 64 * 1024:
                    call_args = candidate
            return self._native_store_call(method, call_args)

        def complete() -> object:
            nonlocal fresh_review_json, fresh_allow_authorized, fresh_review
            if fresh_review_json is not None:
                try:
                    return call("complete_codex_live_review", {"fresh_review_json": fresh_review_json})
                except NativeGuardStoreUnavailable as error:
                    if error.reason != "native_guard_store_method_unknown":
                        raise
                    # The old resident refused before dispatch, so no allow was spent.
                    fresh_review_json = None
            if fresh_review is not None:
                from .native_hook_artifact_compose import legacy_live_allow_authorized

                fresh_allow_authorized = legacy_live_allow_authorized(fresh_review, self.guard_home)
                fresh_review = None
            return call("complete_codex_live_decision", {"fresh_allow_authorized": fresh_allow_authorized})

        result = complete()
        evidence_error: Exception | None = None
        if isinstance(result, Mapping) and result.get("error") == _EVIDENCE_REQUIRED:
            if isinstance(request, str):
                stored = self._native_store_call("get_approval_request", {"request_id": request_id})
                if not isinstance(stored, Mapping):
                    return {"completed": False, "error": "request_not_found"}
                request = stored
            args, evidence_error = _live_authority_args(self, request, now=now)
            args["authority_gathered"] = True
            # Never retried: the lookup records a refused row's integrity audit.
            result = complete()
        if not isinstance(result, Mapping):
            return {"completed": False, "error": "continuation_not_recorded"}
        if evidence_error is not None and result.get("error") == "exact_approval_authority_missing":
            raise evidence_error
        return dict(result)

    def settle_claimed_native_review(
        self: _NativeStoreOwner,
        *,
        harness: str,
        artifact_id: str,
        artifact_name: str,
        launch_target: str,
        workspace: str | None,
        identity: str,
        claimed_saved_allow_hash: str,
        claimed_approval_request_id: str | None,
        claim_saved_approval: bool,
        now: str,
        spend_before_ms: int | None = None,
        pause_plan: Mapping[str, object] | None = None,
    ) -> object:
        # The resident runs the retry's Keep blocked check, checks the claimed
        # identity, peeks the exact local-once allow and spends it or falls
        # back to the request's exact Cloud allow, then spends an approve-once
        # for a retry that claims, in one call. The key stays with the keyring
        # here; without it the claimed allow reads as no authority.
        key, key_id = self._policy_integrity_secret_material(create=False)
        reuse: dict[str, object] = {
            "harness": harness,
            "artifact_id": artifact_id,
            "artifact_name": artifact_name,
            "artifact_hash": identity,
            "launch_target": launch_target,
            "workspace": workspace,
            "now": now,
        }
        claim: dict[str, object] = {
            "identity": identity,
            "claimed_saved_allow_hash": claimed_saved_allow_hash,
            "claimed_approval_request_id": claimed_approval_request_id,
            "claim_saved_approval": claim_saved_approval,
        }
        if spend_before_ms is not None:
            # The resident claims nothing once this answer-by time has passed.
            claim["spend_before_ms"] = spend_before_ms
        if pause_plan is not None:
            claim["pause_plan"] = dict(pause_plan)
        if key is not None and key_id is not None:
            try:
                # The resident serves only once its verifier exists; a restart
                # that lost it is restored from the keyring key, as the lookup
                # does.
                self._provision_resident_verifier(key)
            except NativePolicySnapshotError:
                # A verifier the keyring key does not match is tampering
                # evidence: the claimed allow reads as no authority, while the
                # Keep blocked check and the approve-once spend still run.
                key = None
            if key is not None:
                claim.update(integrity_key_b64=encode_key(key), integrity_key_id=key_id)
        # Never retried: a claim spends the approval, and even a live
        # completion's lookup records a refused row's integrity audit, so a
        # call whose reply was lost may already have landed.
        if pause_plan is not None:
            if claim_saved_approval is False and spend_before_ms is None:
                from .native_context import _native_runtime_status_memo

                status = _native_runtime_status_memo()
                if (
                    status.available
                    and status.compatible
                    and status.identity is not None
                    and status.capabilities is not None
                    and status.capabilities.runtime_version == "3.62.0"
                    and "hook-review-pause-v1" in status.capabilities.features
                    and "hook-review-pause-reuse-fallback-v1" not in status.capabilities.features
                ):
                    # This owner only supports the non-consuming scalar lookup.
                    # Select its wire format up front, never after a failed call.
                    from .native_hook_review_pause import legacy_claim_preview

                    del claim["pause_plan"]
                    outcome = self._native_store_call("settle_claimed_native_review", {**reuse, **claim})
                    return legacy_claim_preview(pause_plan, outcome)
            return self._native_store_call("select_claimed_native_review", {**reuse, **claim})
        return self._native_store_call("settle_claimed_native_review", {**reuse, **claim})

    def settle_claimed_native_review_payload(
        self: _NativeStoreOwner,
        *,
        harness: str,
        payload: Mapping[str, object],
        workspace: str | None,
        identity: str,
        claimed_saved_allow_hash: str,
        claimed_approval_request_id: str | None,
        claim_saved_approval: bool,
        now: str,
        spend_before_ms: int | None = None,
        final_review: Mapping[str, object] | None = None,
    ) -> object:
        """Settle a claimed retry while Rust derives its payload identity."""

        key, key_id = self._policy_integrity_secret_material(create=False)
        claim: dict[str, object] = {
            "harness": harness,
            "payload": dict(payload),
            "workspace": workspace,
            "identity": identity,
            "claimed_saved_allow_hash": claimed_saved_allow_hash,
            "claimed_approval_request_id": claimed_approval_request_id,
            "claim_saved_approval": claim_saved_approval,
            "now": now,
        }
        if key is not None and key_id is not None:
            try:
                self._provision_resident_verifier(key)
            except NativePolicySnapshotError:
                key = None
            if key is not None:
                claim.update(integrity_key_b64=encode_key(key), integrity_key_id=key_id)
        if spend_before_ms is not None:
            claim["spend_before_ms"] = spend_before_ms
        if final_review is not None:
            claim["final_review"] = dict(final_review)
            claim["render_expired_retry"] = True
            return self._native_store_call("finish_claimed_native_review", claim)
        return self._native_store_call("settle_claimed_native_review", claim)

    def peek_waited_exact_cloud_package_allow(
        self: _NativeStoreOwner,
        *,
        request_id: str,
        artifact_id: str,
        artifact_hash: str,
        now: str,
        ordinary_decision: Mapping[str, object] | None = None,
    ) -> dict[str, object] | None:
        # The resident reads the exact Cloud allow issued for the request this
        # install queued and waited on, bound to the artifact and hash it is
        # about to run, and only when it outranks the row the ordinary lookup
        # returned. Without the keyring key there is no authority.
        args: dict[str, object] = {
            "request_id": request_id,
            "artifact_id": artifact_id,
            "artifact_hash": artifact_hash,
            "now": now,
        }
        if ordinary_decision is not None:
            args["ordinary_decision"] = dict(ordinary_decision)
        if not _add_exact_cloud_key(self, args):
            return None
        decision = self._native_store_call("peek_waited_exact_cloud_package_allow", args)
        return dict(decision) if isinstance(decision, Mapping) else None

    def consume_waited_exact_cloud_package_allow(
        self: _NativeStoreOwner, decision: Mapping[str, object], *, now: str
    ) -> bool:
        args: dict[str, object] = {
            "request_id": decision.get("request_id"),
            "decision": dict(decision),
            "now": now,
        }
        if not _add_exact_cloud_key(self, args):
            return False
        # Never retried: the spend may have landed when a reply was lost.
        return self._native_store_call("consume_waited_exact_cloud_package_allow", args) is True


def _add_exact_cloud_key(owner: _NativeStoreOwner, args: dict[str, object]) -> bool:
    key, key_id = owner._policy_integrity_secret_material(create=False)
    if key is None or key_id is None:
        return False
    try:
        # The resident serves only once its verifier exists; a restart that
        # lost it is restored from the keyring key.
        owner._provision_resident_verifier(key)
    except NativePolicySnapshotError:
        # A verifier the keyring key does not match is tampering evidence.
        return False
    args.update(integrity_key_b64=encode_key(key), integrity_key_id=key_id)
    return True


def _live_lookup(
    owner: _NativeStoreOwner,
    request: Mapping[str, object],
    *,
    now: str,
    project: bool,
) -> tuple[dict[str, object] | None, dict[str, object] | None]:
    options = {"precheck_projection": True} if project else {}
    base = {"request_id": request["request_id"], "now": now, "cwd": _process_directory(), **options}
    evidence_error = None
    try:
        reply = owner._native_store_call("codex_live_allow_authority", {**base, "native_evidence": True})
    except NativeGuardStoreUnavailable as error:
        if error.reason != _NATIVE_EVIDENCE_REQUIRED:
            raise
        args, evidence_error = _live_authority_args(owner, request, now=now)
        # This lookup can record an integrity audit. Never repeat it on a lost reply.
        reply = owner._native_store_call("codex_live_allow_authority", {**args, **options})
        decision = reply
    else:
        decision = reply.get("native_evidence") if isinstance(reply, Mapping) else None
    if project and isinstance(reply, Mapping) and ("precheck" in reply or "authority_resolved" in reply):
        if not isinstance(reply.get("authority_resolved"), bool) or not isinstance(reply.get("precheck"), Mapping):
            raise NativeGuardStoreUnavailable("Invalid live review projection.")
        if evidence_error is not None and not reply["authority_resolved"]:
            raise evidence_error
        return None, dict(reply)
    if isinstance(decision, Mapping):
        return dict(decision), None
    if evidence_error is not None:
        raise evidence_error
    return None, None


def _live_authority_args(
    owner: _NativeStoreOwner, request: Mapping[str, object], *, now: str
) -> tuple[dict[str, object], Exception | None]:
    """The authority arguments of a Codex live allow, and any evidence error.

    The lookup is only the fallback: evidence that cannot be gathered must not
    hide the exact Cloud allow the resident reads first.
    """
    args: dict[str, object] = {"request_id": request["request_id"], "now": now, "cwd": _process_directory()}
    evidence_error: Exception | None = None
    lookup: dict[str, object] | None = None
    try:
        evidence = owner.policy_lookup_evidence(now=now)
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        evidence_error = error
    else:
        if evidence.degraded_trust_status is None:
            lookup = owner.policy_decision_lookup_request(
                evidence,
                harness=str(request["harness"]),
                artifact_id=_text(request.get("artifact_id")),
                artifact_hash=_text(request.get("artifact_hash")),
                workspace=_text(request.get("workspace")),
                publisher=_text(request.get("publisher")),
                runtime_exact_match_context=None,
                consume_one_shot=False,
            )
    # Read after the evidence, which may mint the key the lookup names.
    key, key_id = owner._policy_integrity_secret_material(create=False)
    if key is not None and key_id is not None:
        owner._provision_resident_verifier(key)
        args["integrity_key_b64"] = encode_key(key)
        args["integrity_key_id"] = key_id
    if lookup is not None:
        # Key bytes travel only at the top level, which the request digest
        # never covers; the resident restores them into the lookup.
        for field in _LOOKUP_KEY_FIELDS:
            lookup.pop(field, None)
        args["lookup"] = lookup
    return args, evidence_error


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


__all__ = ["StoreExactCloudLocalOnceMixin"]
