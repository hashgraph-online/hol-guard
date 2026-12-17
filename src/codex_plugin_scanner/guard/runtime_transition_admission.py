"""Functional candidate admission through the actual package-bound Rust edge.

The caller owns the isolated home, worker and their bounded cleanup. These
probes classify fixed payloads; they never execute either shell command.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .hook_review.hook_worker import HookWorker
from .native_execution import _resident_request
from .native_payload_facts import current_hook_execution_environment
from .native_runtime import NativeRuntimeIdentity, NativeRuntimeStatus, native_runtime_status
from .runtime_transition import TransitionError

_ADMISSION_SEAL = object()
_NATIVE_ADMISSION_FEATURE = "hook-protection-admission-v1"


@dataclass(frozen=True)
class NativeProtectionAdmission:
    operation_id: str
    artifact_generation: str
    # Approved comparison identity, possibly retained outside an extraction.
    # Actual Rust receipts must prove its content digest; this path is never a
    # native launch override or evidence of the loaded process's physical path.
    runtime_identity: NativeRuntimeIdentity
    policy_generation: int
    policy_digest: str
    allow_receipt: dict[str, object]
    deny_receipt: dict[str, object]
    guard_home: Path
    observed_monotonic: float
    installed_hook_evidence: dict[str, object] | None = None
    _seal: object = field(default=None, init=False, repr=False, compare=False)
    _attested_digest: str = field(default="", init=False, repr=False, compare=False)

    def payload(self) -> dict[str, object]:
        result: dict[str, object] = {
            "schema": "hol-guard.native-protection-admission.v1",
            "operation_id": self.operation_id,
            "generation": self.artifact_generation,
            "runtime_identity": {
                "path": str(self.runtime_identity.path),
                "size": self.runtime_identity.size,
                "mtime_ns": self.runtime_identity.mtime_ns,
                "sha256": self.runtime_identity.sha256,
            },
            "policy_generation": self.policy_generation,
            "policy_digest": self.policy_digest,
            "allow_receipt": self.allow_receipt,
            "deny_receipt": self.deny_receipt,
            "guard_home": str(self.guard_home),
            "observed_monotonic": self.observed_monotonic,
        }
        if self.installed_hook_evidence is not None:
            result["installed_hook_evidence"] = self.installed_hook_evidence
        return result


def _admission_bytes(proof: NativeProtectionAdmission) -> bytes:
    return json.dumps(
        proof.payload(),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()


def _seal_verified_admission(proof: NativeProtectionAdmission) -> NativeProtectionAdmission:
    """Mark only the native producer's fully checked in-process observation."""
    object.__setattr__(proof, "_attested_digest", hashlib.sha256(_admission_bytes(proof)).hexdigest())
    object.__setattr__(proof, "_seal", _ADMISSION_SEAL)
    return proof


def verified_admission_payload(proof: object) -> dict[str, object]:
    """Refuse serialized assertions, constructed results and modified receipts."""
    if type(proof) is not NativeProtectionAdmission or proof._seal is not _ADMISSION_SEAL:
        raise TransitionError("functional_proof_missing")
    try:
        encoded = _admission_bytes(proof)
        digest = hashlib.sha256(encoded).hexdigest()
    except (ValueError, TypeError, RuntimeError):
        raise TransitionError("functional_proof_missing") from None
    if not hmac.compare_digest(digest, proof._attested_digest):
        raise TransitionError("functional_proof_missing")
    # Copy nested receipt data so later caller mutations cannot alter the
    # exact observation stored in the signed transition journal.
    return json.loads(encoded)


def probe_native_protection(
    *,
    worker: HookWorker,
    operation_id: str,
    artifact_generation: str,
    expected_runtime: NativeRuntimeIdentity,
    home_dir: Path,
    workspace: Path,
    deadline_monotonic: float,
) -> NativeProtectionAdmission:
    """Require fresh native allow and deny decisions under one ACKed policy."""
    if not operation_id or not artifact_generation:
        raise TransitionError("admission_identity_invalid")

    def check_runtime() -> NativeRuntimeStatus:
        if time.monotonic() >= deadline_monotonic:
            raise TransitionError("admission_deadline_expired")
        status = native_runtime_status()
        if time.monotonic() >= deadline_monotonic:
            raise TransitionError("admission_deadline_expired")
        if (
            status.mode not in {"auto", "force"}
            or not status.available
            or not status.compatible
            or status.identity != expected_runtime
            or status.capabilities is None
            or _NATIVE_ADMISSION_FEATURE not in status.capabilities.features
        ):
            raise TransitionError("admission_runtime_mismatch")
        return status

    check_runtime()
    snapshot = worker.prepare_workspace_policy(workspace, deadline=deadline_monotonic)
    if snapshot is None:
        raise TransitionError("admission_policy_unavailable")
    status = check_runtime()
    generation, digest, allow, deny = _native_probe_receipts(
        snapshot,
        status=status,
        worker=worker,
        expected_runtime=expected_runtime,
        home_dir=home_dir,
        workspace=workspace,
        deadline=deadline_monotonic,
        check_runtime=check_runtime,
    )
    return _seal_verified_admission(
        NativeProtectionAdmission(
            operation_id,
            artifact_generation,
            expected_runtime,
            generation,
            digest,
            allow,
            deny,
            worker.guard_home.resolve(strict=False),
            time.monotonic(),
        )
    )


def _native_probe_receipts(
    snapshot: Mapping[str, object],
    *,
    status: NativeRuntimeStatus,
    worker: HookWorker,
    expected_runtime: NativeRuntimeIdentity,
    home_dir: Path,
    workspace: Path,
    deadline: float,
    check_runtime: Callable[[], NativeRuntimeStatus],
) -> tuple[int, str, dict[str, object], dict[str, object]]:
    environment = current_hook_execution_environment(deadline=deadline)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TransitionError("admission_deadline_expired")
    request_id = uuid.uuid4().hex
    response = _resident_request(
        operation="hook_protection_admission",
        request={
            "guard_home": str(worker.guard_home),
            "request_id": request_id,
            "home_dir": str(home_dir),
            "workspace": str(workspace),
            "execution_environment": environment,
            "expected_runtime": expected_runtime.sha256,
            "snapshot": {key: snapshot.get(key) for key in ("generation", "policy_digest", "runtime_identity", "mode")},
            "budget_ms": max(1, int(remaining * 1000)),
        },
        guard_home=worker.guard_home,
        timeout_seconds=remaining,
        required_feature=_NATIVE_ADMISSION_FEATURE,
        response_schema="guard-hook-protection-admission-result.v1",
        status=status,
    )
    check_runtime()
    result = response.get("result") if response is not None and response.get("request_id") == request_id else None
    if isinstance(result, dict):
        error = result.get("error")
        if error in ("admission_deadline_expired", "admission_policy_mismatch", "admission_request_mismatch"):
            raise TransitionError(error)
        generation, digest = result.get("policy_generation"), result.get("policy_digest")
        allow, deny = result.get("allow_receipt"), result.get("deny_receipt")
        if type(generation) is int and isinstance(digest, str) and isinstance(allow, dict) and isinstance(deny, dict):
            return generation, digest, allow, deny
    raise TransitionError("admission_protection_failed")
