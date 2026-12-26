"""Atomic application of one signed exact Cloud Review receipt."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from ..approval_resolution import approval_resolution_block_reason
from ..approval_scope_selection import resolve_request_scope_selection
from ..approval_scope_support import (
    APPROVAL_SCOPE_CONTRACT_VERSION,
    IneligibleApprovalScopeError,
    request_scope_contract,
)
from ..native_approval_scope import ApprovalScopeUnavailableError
from ..native_runner_authority import NativeRunnerAuthorityError
from ..review_contracts import (
    GuardReviewContractError,
    compute_legacy_local_review_request_claim_hash,
    local_review_request_claim_hash_matches,
    local_review_request_claims,
    remote_approval_uses_workspace_admin_mfa,
    validate_remote_approval_request_binding,
    validated_remote_approval_envelope,
)
from ..review_exact_capability_advertisement import validate_exact_review_envelope_authority as validate_exact_authority
from ..review_native_claim_bindings import native_binding_values_match
from .exact_cloud_review import (
    _UNAVAILABLE,
    EXACT_CLOUD_REVIEW_OPERATION,
    ExactCloudReviewError,
    ExactCloudReviewResolution,
    _audit,
    _capability_digest,
    _exact_action,
    _now,
    _oauth_metadata,
    _oauth_state,
    _reject,
    _request_is_current,
    _text,
    _verified_capability,
)
from .time_support import parse_utc_timestamp

if TYPE_CHECKING:
    from ..store import GuardStore


def apply_exact_cloud_review(
    store: GuardStore,
    *,
    remote_approval: dict[str, object],
    expected_harness: str | None = None,
    now: str | None = None,
) -> ExactCloudReviewResolution:
    """Verify and atomically apply one Cloud decision without policy mutation."""

    current = _now(now)
    try:
        # Queue job timestamps are Cloud-controlled and must never admit an expired receipt.
        envelope = validated_remote_approval_envelope(remote_approval, store=store)
        oauth = _oauth_metadata(store)
    except GuardReviewContractError as error:
        raise _reject(store, str(error), now=current) from error
    except ExactCloudReviewError as error:
        raise _reject(store, error.code, now=current) from error
    delegated_admin_mfa = remote_approval_uses_workspace_admin_mfa(envelope)
    raw_capability: dict[str, object] | None = None
    verified_capability: dict[str, object] | None = None
    if not delegated_admin_mfa:
        try:
            verified_capability = _verified_capability(store, now=current.isoformat())
        except ExactCloudReviewError as error:
            raise _reject(store, error.code, now=current) from error
        loaded_capability = store.exact_cloud_review_state()["capability"]
        if not isinstance(loaded_capability, dict):
            raise _reject(store, "cloud_review_capability_missing", now=current)
        raw_capability = loaded_capability
    try:
        _oauth_state(store)
    except ExactCloudReviewError as error:
        raise _reject(store, error.code, now=current) from error
    receipt_expires_at = _text(envelope.get("expiresAt"))
    envelope_expires_at = parse_utc_timestamp(receipt_expires_at)
    if receipt_expires_at is None or envelope_expires_at is None or envelope_expires_at <= current:
        raise _reject(store, "remote_approval_expired", now=current)
    request_id = _text(envelope.get("localRequestId"))
    receipt_id = _text(envelope.get("receiptId"))
    if request_id is None or receipt_id is None:
        raise _reject(store, "remote_exact_fields_missing", now=current)
    if store.has_exact_cloud_review_receipt(receipt_id):
        raise _reject(store, "remote_exact_replayed", now=current)
    request = store.get_approval_request(request_id)
    if not isinstance(request, dict) or request.get("status") != "pending":
        raise _reject(store, "remote_exact_request_not_pending", now=current)
    raw_request = store.get_raw_approval_request_snapshot(request_id)
    if not isinstance(raw_request, dict) or raw_request.get("status") != "pending":
        raise _reject(store, "remote_exact_request_not_pending", now=current)
    if not _request_is_current(request, now=current):
        raise _reject(store, "remote_exact_request_not_pending", now=current)
    if expected_harness is not None and request.get("harness") != expected_harness:
        raise _reject(store, "remote_exact_harness_mismatch", now=current)
    action = _exact_action(envelope.get("decision"))
    if action is None:
        raise _reject(store, "remote_exact_decision_invalid", now=current)
    if approval_resolution_block_reason(request, guard_home=store.guard_home) is not None or request.get(
        "policy_action"
    ) not in {
        "review",
        "require-reapproval",
    }:
        raise _reject(store, "remote_exact_not_permitted", now=current)
    if envelope.get("scope") != "artifact":
        raise _reject(store, "remote_exact_scope_not_exact", now=current)
    try:
        claim_request, claim_request_claims = _frozen_claim_request(
            store, request_id, envelope, request, raw_request, oauth
        )
        contract = request_scope_contract(claim_request)
        scope = resolve_request_scope_selection(
            claim_request,
            action=action,
            requested_scope="artifact",
            contract_version=APPROVAL_SCOPE_CONTRACT_VERSION,
            contract_digest=contract.digest,
        ).applied_scope
        if not delegated_admin_mfa:
            if verified_capability is None:
                raise _reject(store, "cloud_review_capability_missing", now=current)
            validate_exact_authority(envelope, oauth, capability_id=_capability_digest(verified_capability, store))
        validate_remote_approval_request_binding(
            envelope=envelope,
            request_row=request,
            claim_request_row=claim_request,
            claim_request_claims=claim_request_claims,
            oauth=oauth,
            store=store,
        )
    except NativeRunnerAuthorityError as error:
        raise ExactCloudReviewError(_UNAVAILABLE) from error
    except ApprovalScopeUnavailableError as error:
        raise _reject(store, "native_approval_scope_unavailable", now=current) from error
    except IneligibleApprovalScopeError as error:
        raise _reject(store, "remote_exact_not_permitted", now=current) from error
    except GuardReviewContractError as error:
        raise _reject(store, _binding_error_code(str(error)), now=current) from error
    result = store.resolve_one_request_with_signed_remote_exact_result(
        request_id,
        receipt_id=receipt_id,
        resolution_action=action,
        resolution_scope=scope,
        reason=("Guard Cloud signed team-admin review" if delegated_admin_mfa else "Guard Cloud signed exact review"),
        expected_capability=raw_capability,
        skip_exact_capability=delegated_admin_mfa,
        expected_oauth_binding={
            "deviceId": oauth.device_id,
            "dpopThumbprint": oauth.dpop_thumbprint,
            "grantId": oauth.grant_id,
            "installationId": oauth.installation_id,
            "machineId": oauth.machine_id,
            "runtimeId": oauth.runtime_id,
            "workspaceId": oauth.workspace_id,
        },
        expected_request=request,
        expected_raw_request=raw_request,
        receipt_expires_at=receipt_expires_at,
    )
    return _resolution_from_result(
        store,
        result=result,
        action=action,
        receipt_id=receipt_id,
        request_id=request_id,
        fallback_time=current,
    )


def _frozen_claim_request(
    store: GuardStore,
    request_id: str,
    envelope: dict[str, object],
    live_request: dict[str, object],
    raw_live_request: dict[str, object],
    oauth,
) -> tuple[dict[str, object], list[dict[str, object]] | None]:
    """Match the signed claim against the authenticated immutable outbox snapshot.

    Returns the row to bind and, when already built, that row's claims.
    """

    get_snapshots = getattr(store, "list_review_event_snapshots", None)
    allow_legacy = envelope.get("nativeBindingVersion") is None
    live_claim_request = live_request if allow_legacy else raw_live_request
    if not callable(get_snapshots):
        if allow_legacy:
            raise GuardReviewContractError("remote_approval_claim_hash_mismatch")
        return live_claim_request, None
    try:
        snapshots = get_snapshots(request_id)
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        if allow_legacy:
            raise GuardReviewContractError("remote_approval_claim_hash_mismatch") from error
        return live_claim_request, None
    if not isinstance(snapshots, list) or not snapshots:
        if allow_legacy:
            raise GuardReviewContractError("remote_approval_claim_hash_mismatch")
        return live_claim_request, None
    source_claim_hash = envelope.get("sourceClaimHash")
    matching_snapshots: list[tuple[dict[str, object], dict[str, object], list[dict[str, object]]]] = []
    for snapshot in snapshots:
        if not isinstance(snapshot, dict):
            continue
        try:
            claims = local_review_request_claims(
                request_row=snapshot, oauth=oauth, store=store, advertise_capability=False
            )
        except GuardReviewContractError:
            continue
        claim = next(
            (
                candidate
                for candidate in claims
                if local_review_request_claim_hash_matches(candidate, source_claim_hash, allow_legacy=allow_legacy)
            ),
            None,
        )
        if claim is not None:
            matching_snapshots.append((snapshot, claim, claims))
    if not matching_snapshots:
        if allow_legacy:
            raise GuardReviewContractError("remote_approval_claim_hash_mismatch")
        return live_claim_request, None
    if allow_legacy and any(
        not native_binding_values_match(matching_snapshots[0][1], candidate[1]) for candidate in matching_snapshots[1:]
    ):
        raise GuardReviewContractError("remote_approval_claim_hash_mismatch")
    snapshot, claim, snapshot_claims = matching_snapshots[0]
    try:
        live_claims = local_review_request_claims(
            request_row=live_claim_request, oauth=oauth, store=store, advertise_capability=False
        )
    except GuardReviewContractError as error:
        raise GuardReviewContractError("remote_approval_claim_hash_mismatch") from error
    live_claim = next(
        (
            candidate
            for candidate in live_claims
            if local_review_request_claim_hash_matches(candidate, source_claim_hash, allow_legacy=allow_legacy)
        ),
        None,
    )
    live_hash_matches = live_claim is not None
    if live_claim is None:
        # Compare the live row under the same risk rule as the snapshot claim.
        live_claim = next(
            (candidate for candidate in live_claims if candidate.get("riskCategory") == claim.get("riskCategory")),
            live_claims[0],
        )
    legacy_projection_matches = compute_legacy_local_review_request_claim_hash(
        live_claim
    ) == compute_legacy_local_review_request_claim_hash(claim)
    if (
        not live_hash_matches and (not allow_legacy or not legacy_projection_matches)
    ) or not native_binding_values_match(claim, live_claim):
        raise GuardReviewContractError("remote_approval_claim_hash_mismatch")
    return snapshot, snapshot_claims


def _resolution_from_result(
    store: GuardStore,
    *,
    result: dict[str, object],
    action: str,
    receipt_id: str,
    request_id: str,
    fallback_time: datetime,
) -> ExactCloudReviewResolution:
    checked_at = parse_utc_timestamp(_text(result.get("checked_at"))) or fallback_time
    if result.get("replayed") is True:
        raise _reject(store, "remote_exact_replayed", now=checked_at)
    if result.get("resolved") is not True:
        error = _text(result.get("error")) or "remote_exact_apply_failed"
        raise _reject(store, error, now=checked_at)
    value = result.get("resolved_request")
    resolved = value if isinstance(value, dict) else {}
    resolved_at = parse_utc_timestamp(_text(result.get("resolved_at"))) or checked_at
    _audit(
        store,
        "cloud_review.exact_used",
        {"operation": EXACT_CLOUD_REVIEW_OPERATION, "receipt_id": receipt_id, "request_id": request_id},
        now=resolved_at,
    )
    return ExactCloudReviewResolution(action, receipt_id, request_id, resolved)


def _binding_error_code(code: str) -> str:
    if code in {
        "remote_approval_request_id_mismatch",
        "remote_approval_approval_id_mismatch",
        "remote_approval_harness_mismatch",
        "remote_approval_action_hash_mismatch",
        "remote_approval_claim_hash_mismatch",
        "remote_approval_policy_version_mismatch",
        "remote_approval_nonce_mismatch",
    }:
        return "remote_exact_request_stale"
    if code in {
        "remote_approval_workspace_mismatch",
        "remote_approval_installation_mismatch",
        "remote_approval_machine_mismatch",
        "remote_approval_device_mismatch",
        "remote_approval_grant_mismatch",
    }:
        return "remote_exact_wrong_target"
    if code == "remote_approval_capability_mismatch":
        return "remote_exact_capability_mismatch"
    if code == "remote_approval_reviewer_not_authorized":
        return "remote_exact_reviewer_not_authorized"
    if code == "remote_approval_step_up_required":
        return "remote_exact_step_up_required"
    return code
