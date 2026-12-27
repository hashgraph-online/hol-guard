"""Private captured repair plans for review, never forward authorization.

The file preserves the exact UUID, subject and dependencies between preparation
and authentication. Loading cannot grant repair or select a different runtime.
Factors and grants are deliberately absent from this protocol.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from pathlib import Path
from typing import Literal, cast

from .codex_hook_authority_record import (
    AuthorityRecordRefusedError,
    create_review_request_file,
    read_review_request_file,
    rebuild_reviewed_inverse,
)
from .codex_hook_file_integrity import CodexHookIntegrityError, hook_validation_deadline
from .codex_hook_manifest import (
    CodexHookManifestSpec,
    PreparedCodexHookRepair,
    transition_file,
)
from .codex_hook_recovery import load_hook_authority_receipt
from .codex_publication_inverse_plan import (
    PreparedCodexPublicationInverse,
    check_inverse_prepare_scope,
    inverse_plan_from_rebuilt_payload,
    inverse_prepare_context,
)
from .native_runtime import NativeRuntimeIdentity
from .native_transition_files import _exception, publication, require_deadline, transition_context
from .runtime_transition import (
    _INVERSE_DEADLINE,
    RuntimeTransition,
    TransitionError,
    inverse_recovery_budget,
)

RepairPlan = PreparedCodexHookRepair | PreparedCodexPublicationInverse


def _inverse_from_payload(
    value: object,
    spec: CodexHookManifestSpec,
    deadline: float,
) -> PreparedCodexPublicationInverse:
    # Reconstruct targets and predecessor bytes from the authenticated live WAL.
    # Serialized targets and dependencies never independently confer authority.
    def arguments() -> dict[str, object]:
        home, parameters = inverse_prepare_context(spec)
        return {**parameters, **transition_context(), "home": str(home), "payload": value}

    with inverse_recovery_budget(deadline), hook_validation_deadline(deadline):
        rebuilt = _native_artifact_call(lambda effective: rebuild_reviewed_inverse(arguments, effective), deadline)
        check_inverse_prepare_scope(spec.guard_home)
        return inverse_plan_from_rebuilt_payload(rebuilt.get("payload"))


def _plan_from_payload(value: object, *, home: Path, config: Path) -> PreparedCodexHookRepair:
    # The native runtime owns every shape, context and file-set check; it
    # answers which file is the manifest change.
    answer = publication(
        "repair_request_plan", home, kind="repair", payload=value, guard_home=str(home), config_path=str(config)
    )
    if not isinstance(answer, dict) or type(answer.get("change")) is not int or not isinstance(value, dict):
        raise TransitionError("authority_repair_request_plan_invalid")
    raw_files = cast(list[dict[str, object]], value["files"])
    files = tuple(transition_file(item) for item in raw_files)
    native = cast(dict[str, object], value["native_runtime"])
    plan = PreparedCodexHookRepair(
        files[answer["change"]],
        files,
        home,
        config,
        cast(str, value["operation_id"]),
        NativeRuntimeIdentity(
            Path(cast(str, native["path"])),
            cast(int, native["size"]),
            cast(int, native["mtime_ns"]),
            cast(str, native["sha256"]),
        ),
        Path(cast(str, value["verification_workspace"])),
    )
    # The runtime already refused any normalization that would change a reviewed payload.
    return plan


def _compare(plan: RepairPlan, deadline: float) -> None:
    require_deadline(deadline)
    with inverse_recovery_budget(deadline), hook_validation_deadline(deadline):
        if isinstance(plan, PreparedCodexPublicationInverse):
            plan.compare_before()
            require_deadline(deadline)
            return
        payload, verified = plan.checked_before()
        if not verified:
            # Older runtimes understand the plan but leave verification to the caller.
            RuntimeTransition._compare(payload, "before")
            load_hook_authority_receipt(
                plan.guard_home,
                plan.config_path,
                require_manifest=(plan.manifest_change.after, "authority_repair_request_plan_invalid"),
            )
            RuntimeTransition._compare(plan.payload(), "before")
    require_deadline(deadline)


def _native_read(
    path: Path,
    expected_sha256: str,
    *,
    kind: Literal["repair_request", "inverse_request"],
    home: Path,
    config: Path,
    deadline: float,
    binding: tuple[str, str] | None = None,
) -> dict[str, object]:
    return _native_artifact_call(
        lambda effective: read_review_request_file(
            str(path),
            expected_sha256,
            kind=kind,
            guard_home=str(home),
            config_path=str(config),
            deadline=effective,
            binding=binding,
        ),
        deadline,
    )


def _native_artifact_call(request: Callable[[float], dict[str, object] | None], deadline: float) -> dict[str, object]:
    with inverse_recovery_budget(deadline):
        effective = _INVERSE_DEADLINE.get() or deadline
        try:
            answer = request(effective)
        except AuthorityRecordRefusedError as exc:
            if time.monotonic() >= effective:
                raise TransitionError("deadline_exceeded") from exc
            raise TransitionError(f"authority_repair_request_{exc.reason}") from exc
    if answer is None:
        require_deadline(effective)
        raise TransitionError("authority_repair_request_runtime_unavailable")
    artifact_error, key_error = answer.get("artifact_error"), answer.get("key_error")
    if isinstance(artifact_error, str):
        raise TransitionError(artifact_error)
    if isinstance(artifact_error, dict):
        raise _exception(artifact_error)
    if isinstance(key_error, str):
        raise CodexHookIntegrityError.from_reason("key", key_error)
    return answer


def write_codex_hook_repair_request(
    path: Path,
    plan: RepairPlan,
    *,
    deadline_monotonic: float,
) -> str:
    """Exclusively create a private review artifact; return its exact digest."""
    require_deadline(deadline_monotonic)
    inverse = isinstance(plan, PreparedCodexPublicationInverse)
    if not inverse:
        plan = _plan_from_payload(plan.payload(), home=plan.guard_home, config=plan.config_path)
    kind = "inverse_request" if inverse else "repair_request"
    payload, subject = plan.payload(), plan.subject()
    _compare(plan, deadline_monotonic)
    created = _native_artifact_call(
        lambda effective: create_review_request_file(
            str(path),
            kind=kind,
            guard_home=str(plan.guard_home),
            config_path=str(plan.config_path),
            operation_id=plan.operation_id,
            plan=payload,
            subject=subject,
            deadline=effective,
        ),
        deadline_monotonic,
    )
    digest = created.get("sha256")
    if not isinstance(digest, str):
        raise TransitionError("authority_repair_request_changed")
    _compare(plan, deadline_monotonic)
    return digest


def load_codex_hook_repair_request(
    path: Path,
    *,
    guard_home: Path,
    config_path: Path,
    expected_sha256: str,
    deadline_monotonic: float,
    inverse_spec: CodexHookManifestSpec | None = None,
) -> RepairPlan:
    """Authenticate and compare the captured plan; never regenerate or grant."""
    require_deadline(deadline_monotonic)
    if not isinstance(expected_sha256, str):
        raise TransitionError("authority_repair_request_digest_invalid")
    home = guard_home.resolve(strict=False)
    config = config_path.parent.resolve(strict=False) / config_path.name
    kind = "inverse_request" if inverse_spec is not None else "repair_request"
    answer = _native_read(path, expected_sha256, kind=kind, home=home, config=config, deadline=deadline_monotonic)
    require_deadline(deadline_monotonic)
    payload, signed_at = answer.get("payload"), answer.get("signed_at")
    if not isinstance(payload, dict) or not isinstance(signed_at, str):
        raise TransitionError("authority_repair_request_runtime_unavailable")
    plan = (
        _inverse_from_payload(payload["plan"], inverse_spec, deadline_monotonic)
        if inverse_spec is not None
        else _plan_from_payload(payload["plan"], home=home, config=config)
    )
    binding = (plan.operation_id, plan.subject())
    _compare(plan, deadline_monotonic)
    checked = _native_read(
        path, expected_sha256, kind=kind, home=home, config=config, deadline=deadline_monotonic, binding=binding
    )
    expires = checked.get("expires_monotonic")
    if (
        checked.get("verified") is not True
        or not isinstance(expires, (int, float))
        or isinstance(expires, bool)
        or not math.isfinite(expires)
    ):
        raise TransitionError("authority_repair_request_changed")
    require_deadline(deadline_monotonic)
    if time.monotonic() >= expires:
        raise TransitionError("authority_repair_request_expired")
    return plan
