"""Resident bridge for the store-policy ops: reuse claim and miss diagnostic.

Rust owns the authority for both. ``GuardStore`` only procures the
OS-keyring-facing integrity evidence (state and HMAC keys), ships it with the
request, and decodes the answer. A missing, malformed or mismatched reply is
never a reason to recompute anything in Python: the claim reports ``False`` and
the diagnostic raises ``ValueError``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
from collections.abc import Callable, Collection, Mapping, Sequence
from pathlib import Path
from typing import Any
from uuid import uuid4

from .native_context import _canonical_request_sha256, ensure_resident_prerequisite
from .native_execution import _resident_request
from .native_guard_store import (
    _SQLITE_BUSY,
    _SQLITE_ERROR,
    GUARD_STORE_FEATURE,
    POLICY_CLAIM_BINDING_FEATURE,
    NativeGuardStoreUnavailable,
    _unavailable,
)
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success
from .policy_integrity import is_remote_policy_source

CLAIM_APPROVAL_REUSE_FEATURE = "claim-approval-reuse-v1"
APPROVAL_REUSE_DIAGNOSTIC_FEATURE = "approval-reuse-diagnostic-v1"
_CLAIM_REQUEST_SCHEMA = "guard-claim-approval-reuse-request.v1"
_CLAIM_RESULT_SCHEMA = "guard-claim-approval-reuse-result.v1"
_DIAGNOSTIC_REQUEST_SCHEMA = "guard-approval-reuse-diagnostic-request.v1"
_DIAGNOSTIC_RESULT_SCHEMA = "guard-approval-reuse-diagnostic-result.v1"
_CLAIM_MAX_BYTES = 512 * 1024
_TIMEOUT_SECONDS = 10.0
DIAGNOSTIC_UNAVAILABLE = "native_approval_reuse_diagnostic_unavailable"
# Store-resident sources a signed policy bundle's validity depends on. The
# resident re-reads every one of them under the claim's write lock and refuses
# the claim when any differs from what the evidence was gathered against.
BUNDLE_STATE_KEYS = (
    "policy_bundle",
    "policy_bundle_keyring",
    "supply_chain_bundle_keyring",
    "managed_policy_bundle_keyring_provenance",
    "policy_bundle_acceptance_checkpoint",
)
_LOCAL_DEVICE_KEY = "local-device"

IntegrityEvidence = Mapping[str, object]
EvidenceProvider = Callable[[bool, bool], IntegrityEvidence]


class ApprovalReuseDiagnosticUnavailableError(ValueError):
    """The resident could not diagnose a saved-allow miss; nothing was recomputed.

    Still a ``ValueError`` whose text is :data:`DIAGNOSTIC_UNAVAILABLE`.
    Callers fail closed on it and never treat the absence of a diagnosis as
    evidence that a saved allow is usable.
    """

    def __init__(self) -> None:
        super().__init__(DIAGNOSTIC_UNAVAILABLE)


def encode_key(key: bytes | None) -> str | None:
    return base64.urlsafe_b64encode(key).rstrip(b"=").decode("ascii") if key is not None else None


def _state_digest(connection: sqlite3.Connection, state_key: str) -> str | None:
    row = connection.execute("select payload_json from sync_state where state_key = ?", (state_key,)).fetchone()
    if row is None or row[0] is None:
        return None
    return hashlib.sha256(str(row[0]).encode("utf-8")).hexdigest()


def claim_evidence_binding(
    connection: sqlite3.Connection,
    *,
    bundle: bool,
    cloud_workspace_id: str | None = None,
) -> dict[str, object]:
    """Name the store-resident sources the claim evidence is gathered against.

    Read this *before* deriving the evidence it binds: a source that moves
    afterwards then differs from the binding when the resident re-reads it
    under the claim's write lock, and the claim is refused.
    """

    binding: dict[str, object] = {"sync_state_sha256": {}}
    if not bundle:
        return binding
    binding["sync_state_sha256"] = {key: _state_digest(connection, key) for key in BUNDLE_STATE_KEYS}
    # Absent values are omitted, not sent as null: the resident re-serializes the
    # request without its unset options, and the reply digest must match.
    if cloud_workspace_id is not None:
        binding["cloud_workspace_id"] = cloud_workspace_id
    device = connection.execute(
        "select installation_id, device_label from guard_devices where device_key = ?",
        (_LOCAL_DEVICE_KEY,),
    ).fetchone()
    if device is not None:
        binding["device"] = {"installation_id": str(device[0]), "device_label": str(device[1])}
    return binding


_HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
# The bundle's 3 MiB compact character envelope can persist as 36 MiB of
# ASCII-escaped JSON. Other bounded authority documents/metadata need generous
# room too. The aggregate limits only the *new* native route; an unusual wider
# existing store selects its original compatibility read before any dispatch.
_CLAIM_SOURCE_ROW_BYTES = 48 * 1024 * 1024
_CLAIM_SOURCE_TOTAL_BYTES = 96 * 1024 * 1024
_CLAIM_SOURCE_KEYS = (*BUNDLE_STATE_KEYS, "oauth_local_credentials")


class NativePolicyClaimBindingUnavailable(NativeGuardStoreUnavailable):
    """No native source snapshot was available; this claim has no binding."""


def _binding_unavailable(
    reason: str = "native_guard_store_policy_claim_binding_unbound",
) -> NativePolicyClaimBindingUnavailable:
    original = _unavailable(reason)
    error = NativePolicyClaimBindingUnavailable(*original.args)
    error.reason = original.reason
    setattr(error, "sqlite_errorcode", _SQLITE_ERROR)  # noqa: B010
    return error


def _claim_binding_budget_supported(store: Any) -> bool:
    """The compatibility selector reads only fixed-row counts and byte lengths."""
    with store._connect() as connection:
        count, distinct, total, widest, invalid = connection.execute(
            """
            select count(*), count(distinct state_key),
                   coalesce(sum(length(cast(payload_json as blob))), 0),
                   coalesce(max(length(cast(payload_json as blob))), 0),
                   coalesce(sum(case when typeof(payload_json) = 'text' then 0 else 1 end), 0)
            from sync_state where state_key in (?, ?, ?, ?, ?, ?)
            """,
            _CLAIM_SOURCE_KEYS,
        ).fetchone()
        if (
            count > len(_CLAIM_SOURCE_KEYS)
            or count != distinct
            or total > _CLAIM_SOURCE_TOTAL_BYTES
            or widest > _CLAIM_SOURCE_ROW_BYTES
            or invalid
        ):
            return False
        count, widest, invalid = connection.execute(
            """
            select count(*),
                   coalesce(max(length(cast(installation_id as blob)) +
                                length(cast(device_label as blob))), 0),
                   coalesce(sum(case when typeof(installation_id) = 'text' and
                                          typeof(device_label) = 'text' then 0 else 1 end), 0)
            from guard_devices where device_key = ?
            """,
            (_LOCAL_DEVICE_KEY,),
        ).fetchone()
        return count <= 1 and widest <= _CLAIM_MAX_BYTES and not invalid


def native_claim_binding_available(store: Any) -> bool:
    """Select the native read before any dispatch, never minting a prerequisite."""
    from .store_connection_scope import owns_scope

    if owns_scope(store):
        return False
    status = native_runtime_status()
    return bool(
        status.available
        and status.compatible
        and status.identity is not None
        and status.capabilities is not None
        and {GUARD_STORE_FEATURE, POLICY_CLAIM_BINDING_FEATURE, "resident-protocol-v2"}
        <= set(status.capabilities.features)
        and ensure_resident_prerequisite(store.guard_home, store=store, provision=False)
        and _claim_binding_budget_supported(store)
    )


def native_claim_bundle_binding(store: Any) -> dict[str, object]:
    """Read the fixed bundle source snapshot; malformed/native failure is terminal."""
    try:
        answer = store._native_store_call("policy_claim_bundle_binding", {})
    except NativeGuardStoreUnavailable as error:
        raise _binding_unavailable(error.reason) from error
    except TimeoutError as error:
        raise _binding_unavailable("native_guard_store_policy_claim_binding_deadline") from error
    except sqlite3.OperationalError as error:
        # Only the native contention code has this compatibility contract.
        # Other database errors retain their existing diagnostic behavior.
        if getattr(error, "sqlite_errorcode", None) != _SQLITE_BUSY:
            raise
        raise _binding_unavailable("native_guard_store_busy") from error
    if not isinstance(answer, dict) or set(answer) - {"sync_state_sha256", "cloud_workspace_id", "device"}:
        raise _binding_unavailable()
    hashes = answer.get("sync_state_sha256")
    if (
        not isinstance(hashes, dict)
        or set(hashes) != set(BUNDLE_STATE_KEYS)
        or not all(
            digest is None or (isinstance(digest, str) and _HEX_SHA256.fullmatch(digest) is not None)
            for digest in hashes.values()
        )
    ):
        raise _binding_unavailable()
    if "cloud_workspace_id" in answer and (
        not isinstance(answer["cloud_workspace_id"], str) or not answer["cloud_workspace_id"].strip()
    ):
        raise _binding_unavailable()
    if "device" in answer:
        device = answer["device"]
        if (
            not isinstance(device, dict)
            or set(device) != {"installation_id", "device_label"}
            or not all(isinstance(value, str) for value in device.values())
        ):
            raise _binding_unavailable()
    # The explicit claim's request uses the default ASCII-escaping JSON
    # encoding. Check the validated binding with that same encoding, not the
    # native reply's UTF-8 representation. Each consumer still independently
    # bounds its entire envelope (the lookup has a smaller transport limit).
    try:
        if len(json.dumps(answer).encode("utf-8")) > _CLAIM_MAX_BYTES:
            raise _binding_unavailable("native_guard_store_policy_claim_binding_limit")
    except (TypeError, UnicodeError, ValueError) as error:
        raise _binding_unavailable() from error
    return answer


def claim_integrity_evidence(
    store: Any, decisions: Sequence[Mapping[str, object]], current_time: str
) -> dict[str, object]:
    """Procure the integrity evidence the resident needs to claim ``decisions``."""

    evidence: dict[str, object] = {}
    needs_bundle = any(decision.get("source") == "policy-bundle" for decision in decisions)
    if any(isinstance(decision.get("approval_id"), str) and decision.get("approval_id") for decision in decisions):
        local_key, local_key_id = store._policy_integrity_secret_material(create=False)
        evidence["local_once_integrity_key_b64"] = encode_key(local_key)
        evidence["local_once_integrity_key_id"] = local_key_id
    if any(
        not (isinstance(decision.get("approval_id"), str) and decision.get("approval_id"))
        and isinstance(decision.get("source"), str)
        and not is_remote_policy_source(str(decision["source"]))
        for decision in decisions
    ):
        with store._connect() as connection:
            evidence["integrity_state"] = (
                store._refresh_policy_integrity_state(connection, now=current_time, create_key=True) or {}
            )
        key, key_id = store._policy_integrity_secret_material(create=True)
        evidence["integrity_key_b64"] = encode_key(key)
        evidence["integrity_key_id"] = key_id
    # The evidence above is derived outside the claim's write lock. Name the
    # store-resident sources it depends on *before* the resident derives the
    # bundle identities, so anything that moves afterwards makes it refuse
    # the claim when it re-reads them under the lock.
    if needs_bundle and native_claim_binding_available(store):
        evidence["evidence_binding"] = native_claim_bundle_binding(store)
    else:
        with store._connect() as connection:
            evidence["evidence_binding"] = claim_evidence_binding(
                connection,
                bundle=needs_bundle,
                cloud_workspace_id=store._cloud_workspace_id_from_connection(connection) if needs_bundle else None,
            )
    return evidence


def _payload(
    response: dict[str, object] | None,
    request: dict[str, object],
    guard_home: Path,
    *,
    failure_reason: str = "native_store_policy_binding",
    payload_validator: Callable[[dict[str, object]], bool] | None = None,
    bound_error_failure_codes: Collection[str] = (),
) -> dict[str, object] | None:
    """The ``ok`` payload of a reply bound to ``request``, else ``None``.

    ``_resident_request`` is called with ``record_success=False``, so resident
    health is recorded here. A reply bound to the request (same id and request
    digest) is the resident's real answer and counts as a success, including a
    bound ``error`` such as store contention, which still yields ``None``. An
    unbound reply or an ``ok`` reply with a malformed payload counts as a
    failure, recorded under ``failure_reason`` so resident health names the
    bridge that saw it instead of blaming the store-policy ops for every
    caller that shares this helper.
    """

    if response is None:
        return None
    try:
        digest = "sha256:" + _canonical_request_sha256(request)
    except (TypeError, ValueError):
        return None
    bound = response.get("request_id") == request["request_id"] and response.get("request_sha256") == digest
    status, payload = response.get("status"), response.get("payload")
    ok_reply = status == "ok" and response.get("code") == "ok"
    usable = False
    if ok_reply and isinstance(payload, dict):
        usable = True
        if payload_validator is not None:
            try:
                usable = payload_validator(payload)
            except (TypeError, ValueError, KeyError):
                usable = False
    code = response.get("code")
    bound_error = status == "error" and isinstance(code, str) and code not in bound_error_failure_codes
    healthy = bound and (usable or bound_error)
    identity = native_runtime_status().identity
    if identity is not None:
        if healthy:
            native_record_resident_success(identity.sha256, guard_home)
        else:
            native_record_resident_failure(identity.sha256, guard_home, reason=failure_reason)
    return payload if bound and usable and isinstance(payload, dict) else None


def native_claim_approval_reuse_decisions(
    *,
    store_path: Path | str,
    guard_home: Path,
    decisions: Sequence[Mapping[str, object]],
    now: str,
    evidence: IntegrityEvidence,
    consume_local_once: bool = False,
) -> bool:
    """Ask the resident to claim a batch of saved allows; ``False`` on no answer."""

    request: dict[str, object] = {
        "schema": _CLAIM_REQUEST_SCHEMA,
        "request_id": f"claim-approval-reuse-{uuid4().hex}",
        "store_path": str(store_path),
        "guard_home": str(guard_home),
        "decisions": [dict(decision) for decision in decisions],
        "now": now,
        **{key: value for key, value in evidence.items() if value is not None},
    }
    if consume_local_once:
        request["consume_local_once"] = True
    try:
        response = _resident_request(
            operation="claim_approval_reuse_decisions",
            request=request,
            guard_home=guard_home,
            timeout_seconds=_TIMEOUT_SECONDS,
            required_feature=CLAIM_APPROVAL_REUSE_FEATURE,
            response_schema=_CLAIM_RESULT_SCHEMA,
            max_request_bytes=_CLAIM_MAX_BYTES,
            record_success=False,
        )
    except (TypeError, ValueError):
        return False
    payload = _payload(response, request, Path(guard_home))
    return payload is not None and payload.get("claimed") is True


def native_approval_reuse_miss(
    *,
    store_path: Path | str,
    guard_home: Path,
    harness: str,
    artifact_id: str,
    artifact_hash: str | None,
    workspace: str | None,
    publisher: str | None,
    now: str,
    evidence_provider: EvidenceProvider,
) -> tuple[str | None, str | None]:
    """Diagnose a saved-allow miss as ``(reason, stored_hash)``.

    The first call carries no evidence; when the resident finds rows whose
    integrity it must verify it answers with a ``need`` naming the evidence, the
    provider supplies it, and the identical request is repeated with it.
    """

    request: dict[str, object] = {
        "schema": _DIAGNOSTIC_REQUEST_SCHEMA,
        "request_id": f"approval-reuse-diagnostic-{uuid4().hex}",
        "store_path": str(store_path),
        "guard_home": str(guard_home),
        "harness": harness,
        "artifact_id": artifact_id,
        "artifact_hash": artifact_hash,
        "workspace": workspace,
        "publisher": publisher,
        "now": now,
    }
    status = native_runtime_status()
    for _attempt in range(2):
        try:
            response = _resident_request(
                operation="approval_reuse_diagnostic",
                request=request,
                guard_home=guard_home,
                timeout_seconds=_TIMEOUT_SECONDS,
                required_feature=APPROVAL_REUSE_DIAGNOSTIC_FEATURE,
                response_schema=_DIAGNOSTIC_RESULT_SCHEMA,
                record_success=False,
                status=status,
            )
        except (TypeError, ValueError):
            break
        payload = _payload(response, request, Path(guard_home))
        if payload is None:
            break
        if payload.get("need") == "integrity_evidence" and "evidence" not in request:
            evidence = evidence_provider(payload.get("policy") is True, payload.get("local_once") is True)
            request["evidence"] = {key: value for key, value in evidence.items() if value is not None}
            continue
        reason, stored_hash = payload.get("reason"), payload.get("stored_hash")
        if (
            set(payload) == {"reason", "stored_hash"}
            and (reason is None or isinstance(reason, str))
            and (stored_hash is None or isinstance(stored_hash, str))
        ):
            return reason, stored_hash
        break
    raise ApprovalReuseDiagnosticUnavailableError
