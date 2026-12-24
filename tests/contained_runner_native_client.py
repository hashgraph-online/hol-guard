"""Historical native contained-runner client used only by transport contract tests.

The shipped package no longer calls this projection. Keep its old vectors and
strict reply checks in test support without offering a runtime fallback.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from codex_plugin_scanner.guard.native_execution import (
    _CONTAINED_EXECUTION_FEATURE,
    _CONTAINED_RUNNER_TRANSPORT_SLACK_SECONDS,
    _common_result_fields,
    _request_id,
    _require_str,
    _resident_request,
)
from codex_plugin_scanner.guard.runtime.effect_decision import EffectDecision, PositiveProof


@dataclass(frozen=True, slots=True)
class ContainedRunnerResult:
    exit_code: int
    stdout: str
    stderr: str
    proof: PositiveProof
    decision: EffectDecision
    operation_id: str


class ContainedVerdictUnavailableError(RuntimeError):
    """The resident gave no usable verdict for a contained launch.

    Raised only for a caller that asked for it: a transport failure, a missing
    feature, a schema mismatch or an undecodable reply, as distinct from a
    well-formed reply that returns the launch to review.
    """


def _contained_request(
    *,
    op_prefix: str,
    request_schema: str,
    workspace: Path,
    manager: str,
    argv: Sequence[str],
    guard_home: Path,
    extra_fields: dict[str, object] | None = None,
    timeout_seconds: float = 10.0,
    require_verdict: bool = False,
) -> dict[str, object] | None:
    request: dict[str, object] = {
        "schema": request_schema,
        "request_id": _request_id(op_prefix),
        "workspace": str(workspace),
        "manager": manager,
        "argv": list(argv),
        "guard_home": str(guard_home),
    }
    if extra_fields:
        request.update(extra_fields)
    decoded = _resident_request(
        operation=op_prefix,
        request=request,
        guard_home=guard_home,
        timeout_seconds=timeout_seconds,
        required_feature=_CONTAINED_EXECUTION_FEATURE,
    )
    if decoded is None:
        if require_verdict:
            raise ContainedVerdictUnavailableError("resident_unavailable")
        return None
    refusal = decoded.get("refusal")
    if isinstance(refusal, str) and refusal:
        # The resident decided this launch must stop rather than return to
        # review, where it would otherwise run uncontained.
        raise SystemExit(refusal)
    result = decoded.get("result")
    if isinstance(result, dict):
        return result
    if require_verdict and result is not None:
        raise ContainedVerdictUnavailableError("result_invalid")
    return None


_CONTAINED_RUNNER_MAX_SECONDS = 600.0


def _contained_runner_request(
    *,
    op_prefix: str,
    request_schema: str,
    workspace: Path,
    manager: str,
    argv: Sequence[str],
    guard_home: Path,
    shim_directory: Path,
    environment: Mapping[str, str],
    timeout_seconds: float,
    require_verdict: bool = False,
) -> dict[str, object] | None:
    """Send one contained local-runner request.

    ``timeout_seconds`` is the contained process timeout. The transport budget
    adds slack so the resident, not the client, reports a process timeout, and
    the resident's per-operation ceiling is raised to match.
    """

    process_timeout = min(max(float(timeout_seconds), 0.1), _CONTAINED_RUNNER_MAX_SECONDS)
    extra_fields: dict[str, object] = {
        "shim_directory": str(shim_directory),
        "environment": dict(environment),
        "timeout_seconds": process_timeout,
    }
    return _contained_request(
        op_prefix=op_prefix,
        request_schema=request_schema,
        workspace=workspace,
        manager=manager,
        argv=argv,
        guard_home=guard_home,
        extra_fields=extra_fields,
        timeout_seconds=process_timeout + _CONTAINED_RUNNER_TRANSPORT_SLACK_SECONDS,
        require_verdict=require_verdict,
    )


# runner -> (resident operation, request schema). The node and TypeScript
# requests carry only the shim's manager and argv; the resident parses the
# launch intent itself.
_RUNNER_OPERATIONS = {
    "node": ("contained_node_execute", "guard-contained-node-execute-request.v2"),
    "typescript": ("contained_typescript_execute", "guard-contained-typescript-execute-request.v2"),
    "package_script": ("contained_package_script_execute", "guard-contained-package-script-execute-request.v1"),
}


def contained_runner_execute_native(
    runner: str,
    workspace: Path,
    manager: str,
    argv: Sequence[str],
    *,
    guard_home: Path,
    shim_directory: Path,
    environment: Mapping[str, str],
    timeout_seconds: float = 120.0,
    require_verdict: bool = False,
) -> ContainedRunnerResult | None:
    """Run one exact local runner in the resident and decode its typed result.

    A node launch the resident refuses outright raises ``SystemExit`` with
    the resident's reason instead of returning to review. With
    ``require_verdict``, a reply that carries no usable verdict raises
    ``ContainedVerdictUnavailableError`` instead of returning ``None``.
    """

    operation, request_schema = _RUNNER_OPERATIONS[runner]
    result = _contained_runner_request(
        op_prefix=operation,
        request_schema=request_schema,
        workspace=workspace,
        manager=manager,
        argv=argv,
        guard_home=guard_home,
        shim_directory=shim_directory,
        environment=environment,
        timeout_seconds=timeout_seconds,
        require_verdict=require_verdict,
    )
    if result is None:
        return None
    try:
        return _contained_runner_result(result)
    except (KeyError, TypeError, ValueError):
        if require_verdict:
            raise ContainedVerdictUnavailableError("result_invalid") from None
        return None


contained_node_execute_native = partial(contained_runner_execute_native, "node")
contained_typescript_execute_native = partial(contained_runner_execute_native, "typescript")
contained_package_script_execute_native = partial(contained_runner_execute_native, "package_script")


def _contained_runner_result(payload: dict[str, Any]) -> ContainedRunnerResult:
    fields = _common_result_fields(payload)
    return ContainedRunnerResult(**fields, operation_id=_require_str(payload, "operation_id"))
