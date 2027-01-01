"""Private captured repair plans for review, never forward authorization.

The file preserves the exact UUID, subject and dependencies between preparation
and authentication. Loading cannot grant repair or select a different runtime.
Factors and grants are deliberately absent from this protocol.
"""

from __future__ import annotations

import math
import os
import time
from collections.abc import Callable
from pathlib import Path

from .codex_hook_authority_record import (
    AuthorityRecordRefusedError,
    create_review_request_file,
)
from .codex_hook_file_integrity import (
    CodexHookIntegrityError,
    active_hook_validation_deadline,
    hook_validation_deadline,
)
from .codex_hook_manifest import (
    PreparedCodexHookRepair,
    transition_file,
)
from .codex_publication_inverse_plan import (
    PreparedCodexPublicationInverse,
    check_inverse_prepare_scope,
    inverse_plan_from_rebuilt_payload,
    inverse_prepare_context,
)
from .harness_context import HarnessContext
from .native_stdio import session
from .native_transition_files import _exception, decode_runtime_identity, require_deadline, transition_context
from .runtime_transition import (
    _INVERSE_DEADLINE,
    TransitionError,
    inverse_recovery_budget,
)

RepairPlan = PreparedCodexHookRepair | PreparedCodexPublicationInverse


def _decode_repair(answer: dict[str, object], home: Path, config: Path) -> PreparedCodexHookRepair:
    value, change = answer.get("plan"), answer.get("change")
    if type(change) is not int or not isinstance(value, dict):
        raise TransitionError("authority_repair_request_plan_invalid")
    raw_files, operation, workspace = value.get("files"), value.get("operation_id"), value.get("verification_workspace")
    if (
        not isinstance(raw_files, list)
        or not 0 <= change < len(raw_files)
        or not all(isinstance(item, dict) for item in raw_files)
        or not isinstance(operation, str)
        or not operation
        or not isinstance(workspace, str)
        or not Path(workspace).is_absolute()
    ):
        raise TransitionError("authority_repair_request_plan_invalid")
    files = tuple(transition_file(item) for item in raw_files)
    return PreparedCodexHookRepair(
        files[change],
        files,
        home,
        config,
        operation,
        decode_runtime_identity(value.get("native_runtime")),
        Path(workspace),
    )


def prepare_review(context: HarnessContext, *, inverse: bool, workspace: Path, deadline_monotonic: float) -> RepairPlan:
    """Capture the complete review and verifier identity before collecting factors."""
    from .codex_harness_client import _launch_facts, recovery_context
    from .codex_hook_authority_record import prepare_recovery
    from .native_transition_files import inspection_facts

    require_deadline(deadline_monotonic)
    home = context.guard_home.resolve(strict=False)
    if inverse:
        check_inverse_prepare_scope(home)
    plan, operation = prepare_recovery(
        "review_inverse" if inverse else "review_repair",
        home if inverse else context.guard_home,
        launch=_launch_facts(context),
        context=recovery_context(context, deadline=deadline_monotonic),
        inspection=inspection_facts(),
        verification_workspace=str(workspace),
    )
    require_deadline(deadline_monotonic)
    config = plan.get("config_path")
    if plan.get("operation_id") != operation or plan.get("guard_home") != str(home) or not isinstance(config, str):
        raise TransitionError("native_transition_invalid")
    if inverse:
        check_inverse_prepare_scope(home)
        return inverse_plan_from_rebuilt_payload(plan)
    return _decode_repair({"plan": plan, "change": 0}, home, Path(config))


def _capture(plan: RepairPlan) -> dict[str, object]:
    context = {} if isinstance(plan, PreparedCodexPublicationInverse) else transition_context()
    return {**context, "home": os.path.abspath(plan.guard_home), **plan._fields()}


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
    with inverse_recovery_budget(deadline_monotonic), hook_validation_deadline(deadline_monotonic):
        if isinstance(plan, PreparedCodexPublicationInverse):
            check_inverse_prepare_scope(plan.guard_home)
        created = _native_artifact_call(
            lambda effective: create_review_request_file(
                str(path),
                kind="inverse_request" if inverse else "repair_request",
                guard_home=str(plan.guard_home),
                config_path=str(plan.config_path),
                operation_id=plan.operation_id,
                plan=plan._fields(),
                context=transition_context,
                deadline=effective,
            ),
            deadline_monotonic,
        )
        if inverse:
            check_inverse_prepare_scope(plan.guard_home)
    require_deadline(deadline_monotonic)
    digest = created.get("sha256")
    if created.get("verified") is not True or not isinstance(digest, str):
        raise TransitionError("authority_repair_request_changed")
    return digest


def load_codex_hook_repair_request(
    path: Path,
    *,
    guard_home: Path,
    config_path: Path,
    expected_sha256: str,
    deadline_monotonic: float,
    inverse_context: HarnessContext | None = None,
) -> RepairPlan:
    """Authenticate and compare the captured plan; never regenerate or grant."""
    require_deadline(deadline_monotonic)
    if not isinstance(expected_sha256, str):
        raise TransitionError("authority_repair_request_digest_invalid")
    home = guard_home.resolve(strict=False)
    config = config_path.parent.resolve(strict=False) / config_path.name
    target: dict[str, object] = {
        "path": str(path),
        "guard_home": str(home),
        "config_path": str(config),
        "expected_sha256": expected_sha256,
        "inverse": inverse_context is not None,
    }
    plan: RepairPlan | None = None

    def respond(step: dict[str, object]) -> dict[str, object]:
        nonlocal plan
        if step["op"] == "context":
            if inverse_context is None:
                context = transition_context()
            else:
                root, parameters = inverse_prepare_context(inverse_context)
                context = {**parameters, **transition_context(), "home": str(root)}
            return {"payload": context, "now": time.monotonic()}
        answer = step.get("answer")
        if step["op"] != "decode" or plan is not None or not isinstance(answer, dict):
            raise TransitionError("authority_repair_request_plan_invalid")
        require_deadline(deadline_monotonic)
        if inverse_context is None:
            plan = _decode_repair(answer, home, config)
        else:
            check_inverse_prepare_scope(inverse_context.guard_home)
            plan = inverse_plan_from_rebuilt_payload(answer.get("plan"))
            check_inverse_prepare_scope(plan.guard_home)
        return {
            "payload": _capture(plan),
            "context": transition_context() if inverse_context is not None else None,
            "now": time.monotonic(),
        }

    def read(effective: float) -> dict[str, object] | None:
        deadline = min(effective, active_hook_validation_deadline() or effective)
        reply = session("repair-review-session", deadline, target, respond, limit=64 * 1024 * 1024)
        if reply and isinstance(reply.get("error"), str):
            raise AuthorityRecordRefusedError(reply["error"])
        return reply

    with inverse_recovery_budget(deadline_monotonic), hook_validation_deadline(deadline_monotonic):
        checked = _native_artifact_call(read, deadline_monotonic)
        if isinstance(plan, PreparedCodexPublicationInverse):
            check_inverse_prepare_scope(plan.guard_home)
    expires = checked.get("expires_monotonic")
    if (
        plan is None
        or checked.get("verified") is not True
        or not isinstance(expires, (int, float))
        or isinstance(expires, bool)
        or not math.isfinite(expires)
    ):
        raise TransitionError("authority_repair_request_changed")
    require_deadline(deadline_monotonic)
    if time.monotonic() >= expires:
        raise TransitionError("authority_repair_request_expired")
    return plan
