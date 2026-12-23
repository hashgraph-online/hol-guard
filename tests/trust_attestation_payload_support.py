"""Standalone test clients for the Rust ABOM attestation operations.

Installed inventory uses the production batch path. These helpers replay
the payload, claim, and single-record contracts without shipping a test API.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from codex_plugin_scanner.guard.runtime import trust_attestation as client
from codex_plugin_scanner.guard.runtime.trust_attestation import GuardTrustAttestationSigningConfig


@dataclass(frozen=True, slots=True)
class GuardTrustAttestationVerificationKey:
    key_id: str
    public_key_pem: str
    fingerprint_sha256: str
    public_jwk_thumbprint: str | None = None


_SIGNED_PAYLOAD_RULES = {"require_signed_at": True, "require_nonce": True, "require_subject_bindings": True}


def build_trust_attestation_payload(
    *,
    agent_id: str,
    analyzer_id: str | None = None,
    analyzer_spec_version: str | None = None,
    analyzer_version: str | None = None,
    item_id: str,
    item_kind: str,
    content_hash: str,
    captured_at: str,
    evidence_hash: str,
    evidence_schema_version: str | None = None,
    scope: str,
    challenge_id: str | None = None,
    expires_at: str | None = None,
    installation_id: str | None = None,
    nonce: str | None = None,
    sequence: int | None = None,
    upload_id: str | None = None,
    policy_version: str | None = None,
    workspace_id: str | None = None,
    device_id: str | None = None,
    layer_id: str | None = None,
    layer_type: str | None = None,
    adapter_id: str | None = None,
    adapter_version: str | None = None,
    config_path_hash: str | None = None,
    repository_id: str | None = None,
    claim_hash: str | None = None,
) -> dict[str, object]:
    fields: dict[str, object] = {
        "agent_id": agent_id,
        "analyzer_id": analyzer_id,
        "analyzer_spec_version": analyzer_spec_version,
        "analyzer_version": analyzer_version,
        "item_id": item_id,
        "item_kind": item_kind,
        "content_hash": content_hash,
        "captured_at": captured_at,
        "evidence_hash": evidence_hash,
        "evidence_schema_version": evidence_schema_version,
        "scope": scope,
        "challenge_id": challenge_id,
        "expires_at": expires_at,
        "installation_id": installation_id,
        "nonce": nonce,
        "sequence": sequence,
        "upload_id": upload_id,
        "policy_version": policy_version,
        "workspace_id": workspace_id,
        "device_id": device_id,
        "layer_id": layer_id,
        "layer_type": layer_type,
        "adapter_id": adapter_id,
        "adapter_version": adapter_version,
        "config_path_hash": config_path_hash,
        "repository_id": repository_id,
        "claim_hash": claim_hash,
    }
    return client._admitted_payload(
        client.native_runner_authority("trust_attestation_shape", {"op": "build", "fields": fields})
    )


def trust_claim_hash(claim: Mapping[str, object], *, require_layer_identity: bool) -> str:
    """Hash the complete proof-free local claim shown to attestation consumers."""

    answer = client.native_runner_authority(
        "trust_attestation_shape",
        {"op": "claim_hash", "claim": dict(claim), "require_layer_identity": require_layer_identity},
    )
    claim_hash = answer.get("claim_hash")
    if not isinstance(claim_hash, str):
        raise ValueError("Trust claim is not locally derived or has invalid evidence")
    return claim_hash


def _validate_attestation_payload(
    payload: Mapping[str, object],
    *,
    require_signed_at: bool,
    require_nonce: bool = False,
    require_subject_bindings: bool = False,
) -> dict[str, object]:
    answer = client.native_runner_authority(
        "trust_attestation_shape",
        {
            "op": "payload",
            "payload": {str(key): value for key, value in payload.items()},
            "require_signed_at": require_signed_at,
            "require_nonce": require_nonce,
            "require_subject_bindings": require_subject_bindings,
        },
    )
    return client._admitted_payload(answer)


def sign_trust_attestation(
    *,
    payload: Mapping[str, object],
    config: GuardTrustAttestationSigningConfig,
    signed_at: str,
) -> dict[str, object]:
    try:
        validated_payload = _validate_attestation_payload(
            _payload_with_signed_at(payload, signed_at), **_SIGNED_PAYLOAD_RULES
        )
    except ValueError:
        client._raise_for_unloadable_key(config.private_key_pem)
        raise
    return client._signed_attestations(config, [(validated_payload, signed_at)])[0]


def _payload_with_signed_at(
    payload: Mapping[str, object],
    signed_at: object,
) -> dict[str, object]:
    enriched = dict(payload)
    if isinstance(signed_at, str) and signed_at:
        enriched["signedAt"] = signed_at
    return enriched
