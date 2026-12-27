"""Native-backed command diagnostics with explicit unavailability.

This bridge never generates matcher observations in Python. It projects a
request-bound resident response using the authenticated control snapshot that
the caller already holds. It does not initialize or repair control authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ..native_command_effect import NativeCommandEffectMalformedError
from ..native_command_model import _canonical_command_from_native
from ..native_pretool import review_pre_tool_native
from ..runtime_health.reason_codes import raised_at, record_reason
from .command_evaluation import CompositeCommandEvaluation, evaluate_command
from .command_extensions import CommandSafetyExtensionRegistry
from .command_model import CanonicalCommand
from .extension_control_runtime import ExtensionControlRuntimeSnapshot
from .github_workflow_authorization import GitHubWorkflowAuthorization
from .native_command_extension_evidence import NativeCommandExtensionEvidenceError


@dataclass(frozen=True, slots=True, repr=False)
class NativeCommandEvaluation:
    evaluation: CompositeCommandEvaluation
    payload: dict[str, object]
    snapshot: ExtensionControlRuntimeSnapshot


@dataclass(frozen=True, slots=True, repr=False)
class NativeCommandReview:
    """The resident's pre-tool review of a command, before host policy resolves it."""

    command: str
    canonical: CanonicalCommand
    native: dict[str, object]
    snapshot: ExtensionControlRuntimeSnapshot
    guard_home: Path
    cwd: Path | None
    home_dir: Path | None


def native_command_review(
    command: str,
    *,
    guard_home: Path,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    extension_control_snapshot: ExtensionControlRuntimeSnapshot | None = None,
    execution_environment: Mapping[str, object] | None = None,
    timeout_seconds: float = 0.5,
    record_health: bool = True,
    admit_unenrolled: bool = False,
    timeout_ceiling_seconds: float = 1.0,
) -> NativeCommandReview | None:
    """The resident's review of ``command``, or None without a usable native result.

    It needs no host authorization, so a caller that has to spend one can take
    this first and claim only once the resident has answered.

    ``execution_environment`` is the stamp the hook bridge took in the shell
    the command would run in. The rules that have to prove an inherited
    variable away read it from there; without it the runtime answers from its
    own process environment, which in the resident daemon is not the caller's.

    ``admit_unenrolled`` also reviews on a device that never enrolled. Only the
    advisory allow hint asks for it, to tell such a device what setup unlocks;
    every other caller keeps treating any authority failure as no review.

    The review carries the extension evidence the resident decided it on, so
    it can be resolved against ``extension_control_snapshot``.
    """
    snapshot = extension_control_snapshot
    if snapshot is None or (
        snapshot.authority_failure is not None and not (admit_unenrolled and snapshot.awaiting_enrollment)
    ):
        record_reason("native_review_empty", "code=native_review_controls_unavailable")
        return None
    native = review_pre_tool_native(
        command,
        guard_home=guard_home,
        cwd=cwd,
        home_dir=home_dir,
        execution_environment=execution_environment,
        timeout_seconds=timeout_seconds,
        record_health=record_health,
        extension_evidence=True,
        timeout_ceiling_seconds=timeout_ceiling_seconds,
    )
    if native is None:
        return None
    model = native.get("command_model")
    if not isinstance(model, dict):
        record_reason("native_review_empty", "code=native_review_command_model_missing")
        return None
    canonical = _canonical_command_from_native(command, model)
    if canonical is None:
        record_reason("native_review_empty", "code=native_review_command_model_rejected")
        return None
    return NativeCommandReview(command, canonical, native, snapshot, guard_home, cwd, home_dir)


def resolve_native_command_review(
    review: NativeCommandReview,
    *,
    compatibility_action_class: str | None = None,
    compatibility_reason: str | None = None,
    workflow_authorization: GitHubWorkflowAuthorization | None = None,
    registry: CommandSafetyExtensionRegistry | None = None,
) -> NativeCommandEvaluation | None:
    """Resolve a native review against host policy, or None without a usable result.

    ``registry`` is the catalog the resident has active, see ``evaluate_command``.
    """
    try:
        result = evaluate_command(
            review.command,
            canonical_command=review.canonical,
            cwd=review.cwd,
            home_dir=review.home_dir,
            compatibility_action_class=compatibility_action_class,
            compatibility_reason=compatibility_reason,
            workflow_authorization=workflow_authorization,
            extension_control_snapshot=review.snapshot,
            native_extension_evidence=review.native,
            guard_home=review.guard_home,
            registry=registry,
        )
    except (NativeCommandExtensionEvidenceError, NativeCommandEffectMalformedError) as error:
        record_reason("native_review_empty", f"code=native_review_evidence_rejected at={raised_at(error)}")
        return None
    # Native classification and host policy resolution are distinct stages:
    # an authenticated permission/workflow proof can authorize a review-class
    # command. Preserve the original classification separately and never let
    # such a proof relax a native hard block. Actual execution still requires
    # the authoritative native pre-execution decision and receipt.
    if review.native.get("minimum_action") == "block" and result.minimum_action != "block":
        record_reason("native_review_empty", "code=native_review_block_floor_mismatch")
        return None
    return NativeCommandEvaluation(result, review.native, review.snapshot)


def review_command_native(
    command: str,
    *,
    guard_home: Path,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    extension_control_snapshot: ExtensionControlRuntimeSnapshot | None = None,
    compatibility_action_class: str | None = None,
    compatibility_reason: str | None = None,
    workflow_authorization: GitHubWorkflowAuthorization | None = None,
    registry: CommandSafetyExtensionRegistry | None = None,
    execution_environment: Mapping[str, object] | None = None,
    timeout_seconds: float = 0.5,
    record_health: bool = True,
    admit_unenrolled: bool = False,
    timeout_ceiling_seconds: float = 1.0,
) -> NativeCommandEvaluation | None:
    """Return a bound native projection, or None without a usable native result."""
    review = native_command_review(
        command,
        guard_home=guard_home,
        cwd=cwd,
        home_dir=home_dir,
        extension_control_snapshot=extension_control_snapshot,
        execution_environment=execution_environment,
        timeout_seconds=timeout_seconds,
        record_health=record_health,
        admit_unenrolled=admit_unenrolled,
        timeout_ceiling_seconds=timeout_ceiling_seconds,
    )
    if review is None:
        return None
    return resolve_native_command_review(
        review,
        compatibility_action_class=compatibility_action_class,
        compatibility_reason=compatibility_reason,
        workflow_authorization=workflow_authorization,
        registry=registry,
    )


def evaluate_command_native(
    command: str,
    *,
    guard_home: Path,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    extension_control_snapshot: ExtensionControlRuntimeSnapshot | None = None,
    compatibility_action_class: str | None = None,
    compatibility_reason: str | None = None,
    workflow_authorization: GitHubWorkflowAuthorization | None = None,
    registry: CommandSafetyExtensionRegistry | None = None,
    execution_environment: Mapping[str, object] | None = None,
) -> CompositeCommandEvaluation | None:
    reviewed = review_command_native(
        command,
        guard_home=guard_home,
        cwd=cwd,
        home_dir=home_dir,
        extension_control_snapshot=extension_control_snapshot,
        compatibility_action_class=compatibility_action_class,
        compatibility_reason=compatibility_reason,
        workflow_authorization=workflow_authorization,
        execution_environment=execution_environment,
        registry=registry,
    )
    return reviewed.evaluation if reviewed is not None else None
