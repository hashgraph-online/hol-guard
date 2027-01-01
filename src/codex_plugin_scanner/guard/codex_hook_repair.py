"""Exact, owner-bound authorization for missing Codex authority repair.

Publication is provisional and retains a durable inverse. This module cannot
commit protection without native proof. No approval factor or forward grant is
persisted.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .approval_gate import ApprovalGateGrant, validate_grant
from .cli.commands_lifecycle_gate import LifecycleGateRequirement, lifecycle_authority_home
from .codex_hook_file_integrity import check_hook_validation_deadline, hook_validation_deadline
from .codex_hook_manifest import CODEX_AUTHORITY_REPAIR_ACTION, PreparedCodexHookRepair
from .codex_hook_recovery import (
    _commit_observation,
    _error,
    _publication,
    assert_legacy_publication,
    hook_publication_pending,
    recover_hook_publication,
)
from .native_owned import CodexInstallOwner, require_codex_install_owner
from .native_transition_files import claim_repair, require_deadline
from .native_transition_files import publication as publication_record
from .runtime_transition import (
    _INVERSE_DEADLINE,
    TransitionError,
    assert_transition_mutation_allowed,
    inverse_recovery_budget,
)

if TYPE_CHECKING:
    from .runtime_transition_admission import NativeProtectionAdmission
    from .store import GuardStore


class CodexHookRepairError(TransitionError):
    def __init__(self, first_error: Exception, rollback_error: Exception):
        super().__init__("authority_repair_inverse_failed")
        self.first_error = first_error
        self.rollback_error = rollback_error


def _owner_and_pending(
    plan: PreparedCodexHookRepair,
    publication: PendingCodexHookRepair | None = None,
) -> CodexInstallOwner:
    owner = require_codex_install_owner(plan.guard_home)
    if owner.actor != CODEX_AUTHORITY_REPAIR_ACTION:
        raise TransitionError("authority_repair_owner_mismatch")
    assert_transition_mutation_allowed(plan.guard_home)
    if publication is None and hook_publication_pending(plan.guard_home):
        raise TransitionError("authority_repair_publication_pending")
    return owner


@dataclass(frozen=True, slots=True, repr=False)
class CodexHookRepairAuthorization:
    plan: PreparedCodexHookRepair
    authority_home: Path
    grant: ApprovalGateGrant
    owner_operation_id: str
    owner_pid: int
    deadline_monotonic: float
    approved_subject: str

    def check(self) -> None:
        _session(self, "check")

    def compare_before(self) -> None:
        _session(self, "before")


def _validate(home: Path, grant: ApprovalGateGrant | None, subject: str, nonce: str) -> None:
    validate_grant(
        home,
        grant,
        purpose="protection_lifecycle",
        strict=True,
        action=CODEX_AUTHORITY_REPAIR_ACTION,
        scope="local-protection",
        subject=subject,
        session_nonce=nonce,
    )


def authorize_codex_hook_repair(
    plan: PreparedCodexHookRepair,
    *,
    authority_home: Path,
    grant: ApprovalGateGrant | None,
    deadline_monotonic: float,
) -> CodexHookRepairAuthorization:
    require_deadline(deadline_monotonic)
    owner = _owner_and_pending(plan)
    subject = plan.subject()
    expected_home = lifecycle_authority_home(
        plan.guard_home,
        requirement=LifecycleGateRequirement(CODEX_AUTHORITY_REPAIR_ACTION, subject),
    ).resolve(strict=False)
    if authority_home.resolve(strict=False) != expected_home:
        raise TransitionError("approval_authority_mismatch")
    _validate(expected_home, grant, subject, owner.operation_id)
    assert grant is not None
    # Claim before checking files: a failed generation comparison must not
    # become a forward replay with the same proof after an inverse or edit.
    deadline = claim_repair(
        plan.guard_home,
        expires_at=grant.expires_at,
        deadline=deadline_monotonic,
        grant_id=grant.grant_id,
        subject=subject,
        owner_operation_id=owner.operation_id,
        owner_pid=owner.pid,
    )
    authorization = CodexHookRepairAuthorization(
        plan, expected_home, grant, owner.operation_id, owner.pid, deadline, subject
    )
    authorization.compare_before()
    return authorization


@dataclass(frozen=True, slots=True, repr=False)
class PendingCodexHookRepair:
    authorization: CodexHookRepairAuthorization
    binding: tuple[str, ...]
    publication_monotonic: float

    def compare(self, generation: str) -> None:
        if generation not in ("before", "after"):
            raise TransitionError("generation_invalid")
        _session(self.authorization, generation, self)


def verify_and_commit_codex_hook_repair(
    pending: PendingCodexHookRepair,
    *,
    receipt_store: GuardStore | None = None,
) -> NativeProtectionAdmission:
    """Run the configured hook; commit only fresh sealed native protection."""
    _, proof = _session(pending.authorization, "verify", pending, receipt_store=receipt_store)
    if proof is None:
        raise TransitionError("functional_proof_missing")
    return proof


def _inverse_failed_publication(authorization: CodexHookRepairAuthorization, first_error: Exception) -> None:
    try:
        with (
            inverse_recovery_budget(authorization.deadline_monotonic),
            hook_validation_deadline(
                authorization.deadline_monotonic,
            ),
        ):
            recover_hook_publication(authorization.plan.guard_home)
    except Exception as rollback_error:
        raise CodexHookRepairError(first_error, rollback_error) from first_error


def _write(authorization: CodexHookRepairAuthorization, stamp: float, op: str, **options: bool) -> object:
    return publication_record(
        op,
        authorization.plan.guard_home,
        grant_id=authorization.grant.grant_id,
        publication=stamp,
        owner_operation_id=authorization.owner_operation_id,
        owner_pid=authorization.owner_pid,
        deadline=authorization.deadline_monotonic,
        **authorization.plan._fields(),
        **options,
    )


def _publish_repair_manifest(pending: PendingCodexHookRepair) -> None:
    _write(pending.authorization, pending.publication_monotonic, "repair_apply")


def publish_codex_hook_repair(authorization: CodexHookRepairAuthorization) -> PendingCodexHookRepair:
    pending, _ = _session(authorization, "publish")
    if pending is None:
        raise TransitionError("native_transition_invalid")
    return pending


def _session(
    auth: CodexHookRepairAuthorization,
    mode: str,
    pending: PendingCodexHookRepair | None = None,
    *,
    receipt_store: GuardStore | None = None,
    proof: Any = None,
    started: float = 0.0,
) -> tuple[PendingCodexHookRepair | None, NativeProtectionAdmission | None]:
    from .native_stdio import session
    from .runtime_transition_admission import verified_admission_payload
    from .runtime_transition_codex_observer import observe_configured_codex_hook

    plan, deadline = auth.plan, auth.deadline_monotonic
    owner: CodexInstallOwner | None = None
    observation: dict[str, object] | None = None
    published: dict[str, Any] | None = None
    stamp = 0.0
    recover = committed = False

    def perform(step: dict[str, Any]) -> object:
        nonlocal pending, owner, proof, started, observation, recover, committed, published, stamp
        op = step["op"]
        if op == "owner":
            require_deadline(deadline)
            if auth.grant.subject != auth.approved_subject or (
                pending is not None and pending.authorization is not auth
            ):
                raise TransitionError("authority_repair_authorization_invalid")
            owner = _owner_and_pending(plan, pending)
        elif op == "grant":
            _validate(auth.authority_home, auth.grant, auth.approved_subject, auth.owner_operation_id)
        elif op == "claim" and owner is not None:
            home = lifecycle_authority_home(
                plan.guard_home,
                requirement=LifecycleGateRequirement(CODEX_AUTHORITY_REPAIR_ACTION, auth.approved_subject),
            ).resolve(strict=False)
            fields: dict[str, object]
            if pending is None:
                fields = {"current_subject": plan.subject()}
            elif step["binding"] == "legacy":
                checked = plan._checked()
                assert_legacy_publication(pending, owner.operation_id, checked["payload"], step["fields"])
                fields = {"current_subject": checked["subject"]}
            else:
                fields = {**plan._fields(), "repair_identity": pending.binding[0]}
                if step["stage"] is not None:
                    fields.update(
                        compare_bound=True,
                        stage=step["stage"],
                        approved_subject=auth.approved_subject,
                        now=time.monotonic(),
                    )
            return _publication(
                "repair_claim_check",
                plan.guard_home,
                grant_id=auth.grant.grant_id,
                subject=auth.approved_subject,
                owner_operation_id=auth.owner_operation_id,
                owner_pid=auth.owner_pid,
                current_owner_operation_id=owner.operation_id,
                current_owner_pid=owner.pid,
                authority_home=str(auth.authority_home),
                current_authority_home=str(home),
                deadline=deadline,
                publication=None if pending is None else pending.publication_monotonic,
                **fields,
            )
        elif op == "compare":
            return plan.compare(step["stage"], auth.approved_subject, _INVERSE_DEADLINE.get() or deadline)
        elif op == "publish" and pending is None and published is None and mode == "publish":
            stamp = time.monotonic()
            result = _write(auth, stamp, "repair_publish", prepare_inverse=True, bound_receipt=True)
            if not isinstance(result, dict):
                raise _error("invalid")
            published = result
            marker = step["marker"]
            return {
                "count": len(result),
                marker: result.get(marker) is True,
                **{key: isinstance(result[key], str) for key in step["fields"] if key in result},
            }
        elif op == "refuse":
            raise _error(step["reason"])
        elif op == "bind" and published is not None and pending is None:
            check_hook_validation_deadline()
            pending = PendingCodexHookRepair(auth, tuple(published[k] for k in step["fields"]), stamp)
            published = None
            recover = True
        elif op == "apply" and pending and mode == "publish":
            _publish_repair_manifest(pending)
        elif op == "observe" and pending and mode == "verify":
            if plan.native_runtime is None or plan.verification_workspace is None:
                raise TransitionError("authority_repair_native_binding_missing")
            recover = True
            started = time.monotonic()
            proof = observe_configured_codex_hook(
                operation_id=plan.operation_id,
                artifact_generation=step["generation"],
                expected_runtime=plan.native_runtime,
                guard_home=plan.guard_home,
                config_path=plan.config_path,
                workspace=plan.verification_workspace,
                deadline_monotonic=deadline,
                receipt_store=receipt_store,
            )
        elif op == "seal":
            observation = verified_admission_payload(proof)
        elif op == "commit" and pending and observation is not None and mode in ("verify", "commit"):
            _commit_observation(pending, observation, started)
            committed = True
            recover = False
        else:
            raise TransitionError("native_transition_invalid")
        return True

    try:
        with inverse_recovery_budget(deadline), hook_validation_deadline(deadline):
            request: dict[str, object] = {
                "mode": mode,
                "count": None if pending is None else len(pending.binding),
                "receipts": True,
            }
            result = session(
                "repair-session",
                deadline,
                request,
                lambda step: {"value": perform(step)},
                limit=65536,
                feature="repair-session-v2",
            )
            if not committed and (mode in ("verify", "commit") or result != {"done": True}):
                require_deadline(deadline)
                raise TransitionError("native_transition_invalid")
    except Exception as error:
        if recover:
            _inverse_failed_publication(auth, error)
        raise
    return pending, proof
