"""Read a contained run's request and word its refusals.

The sink re-exports these, so callers keep importing them from
``contained_test_hook``.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Mapping
from pathlib import Path
from typing import NamedTuple

from ..desktop_core_currency import OUT_OF_SYNC_REASON, superseded_desktop_core
from .contained_authority import AUTHORITY, authority_unavailable
from .restricted_pytest import RestrictedPytestError

_FAILURE = AUTHORITY["failure"]


def _reject(response: object = None) -> RestrictedPytestError:
    # Only an unavailable *rejected receipt* may change the error wording.
    # Shape validation and unrelated later rejections must not inherit state
    # from a previous native authority call in this process.
    if authority_unavailable(response) and isinstance(response, Mapping):
        superseded = superseded_desktop_core()
        if superseded is not None:
            return RestrictedPytestError(OUT_OF_SYNC_REASON, superseded.message())
        return RestrictedPytestError(_FAILURE, AUTHORITY["unavailable"][response["reason_code"]])
    return RestrictedPytestError(_FAILURE, AUTHORITY["refusal"])


def _names_pytest(command: list[str] | None) -> bool:
    """Whether native authority reads `command` as a pytest run.

    Only the wording of a refusal turns on this, and the planners' own reading
    is what chose that wording, so the question goes back to them rather than to
    a second copy of their grammar here. The copy that stood here read `python
    -Im pytest -q` as something other than pytest, because it looked for `-m` as
    a whole word while the planners read the `m` inside the cluster.

    A command the planners never reached, or an answer native authority cannot
    give, reports the authorization that failed, exactly as an unrecognized
    command does.
    """
    if not command:
        return False
    from ..native_restricted_pytest import restricted_native

    try:
        return restricted_native("pytest_command", {"command": command}, bool) is True
    except RestrictedPytestError:
        return False


def read_contained_test_request(
    path: Path, expected_sha256: str, *, workspace: Path, consume: bool = False
) -> dict[str, object]:
    """Read one bounded private adapter snapshot, without following its leaf.

    Native authority reads it where and as the hook wrote it, at the digest
    the rewritten command pins; any other answer refuses the run.
    """
    from ..native_restricted_pytest import restricted_native

    try:
        return restricted_native(
            "contained_consume_request" if consume else "contained_test_request",
            {"path": path, "sha256": expected_sha256, "workspace": workspace},
            dict,
        )
    except RestrictedPytestError as error:
        if error.reason_code != _FAILURE and (superseded := superseded_desktop_core()) is not None:
            raise RestrictedPytestError(OUT_OF_SYNC_REASON, superseded.message()) from error
        raise _reject() from error


def _verification_failure(response: object) -> RestrictedPytestError:
    if authority_unavailable(response):
        return _reject(response)
    return RestrictedPytestError(_FAILURE, AUTHORITY["verification"])


def check_receipt(
    kind: str,
    plan_profile: str | None,
    command: list[str],
    response: object,
    *,
    role: str = "planned",
    mode: str = "live",
    issued: bool = False,
) -> str:
    """Ask the planner to bind a fresh receipt without forwarding approval details."""
    from ..native_restricted_pytest import restricted_native

    if not isinstance(response, Mapping):
        raise _reject()
    receipt = _project(response, "check", role)

    try:
        answer = restricted_native(
            "contained_expectation",
            {
                "kind": kind,
                "plan_profile": plan_profile,
                "command": command,
                "check": {"role": role, "receipt": receipt},
                "step": {"mode": mode, "issued": issued},
            },
            dict,
        )
    except RestrictedPytestError as error:
        raise _verification_failure(response) from error
    if not isinstance(answer, dict) or set(answer) != {"action"}:
        raise _verification_failure(response)
    action = answer["action"]
    if not isinstance(action, str) or action not in ("finish", "original", "anchor", "reject"):
        raise _verification_failure(response)
    return action


def _project(response: Mapping[str, object], operation: str, role: str = "") -> dict[str, object]:
    """Apply the packaged field allowlist before crossing the process boundary."""
    plan = AUTHORITY["projection"]
    fields = {key: response[key] for key in plan["fields"] if key in response}
    steps = plan["extra"][operation]
    if role in plan["verdict_roles"][operation]:
        steps = [*steps, *plan["extra"]["verdict"]]
    for transform, path, target in steps:
        value: object = response
        for key in path:
            if not isinstance(value, Mapping) or key not in value:
                break
            value = value[key]
        else:
            if transform == "copy":
                fields[target] = value
            elif transform == "object_marker" and isinstance(value, Mapping):
                fields[target] = {}
            elif transform == "digest" and isinstance(value, str):
                fields[target] = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
    return fields


def workspace_evidence(role: str, response: object, *, first: Mapping[str, object] | None = None) -> str:
    """Ask Rust about a chain or host step without forwarding private reason text."""
    from ..native_restricted_pytest import restricted_native

    if not isinstance(response, Mapping) or authority_unavailable(response):
        return "reject"
    current = _project(response, "evidence", role)
    request: dict[str, object] = {"role": role, "current": current}
    if first is not None:
        request["first"] = _project(first, "evidence")
    try:
        answer = restricted_native("contained_expectation", {"evidence": request}, dict)
    except RestrictedPytestError as error:
        raise _verification_failure(response) from error
    if isinstance(answer, dict) and set(answer) == {"evidence"}:
        result = answer["evidence"]
        expected = AUTHORITY["evidence"]
        if isinstance(result, str) and result in expected.get(role, ()):
            return result
    raise _verification_failure(response)


def receipt_route(response: object) -> str:
    """Read the native route without sending command text or approval details."""
    from ..native_restricted_pytest import restricted_native

    if not isinstance(response, Mapping) or authority_unavailable(response):
        return "other"
    fields = _project(response, "route")
    try:
        answer = restricted_native("contained_expectation", {"route": fields}, dict)
    except RestrictedPytestError as error:
        raise _verification_failure(response) from error
    if isinstance(answer, dict) and set(answer) == {"route"}:
        route = answer["route"]
        if isinstance(route, str) and route in AUTHORITY["route"]:
            return route
    raise _verification_failure(response)


def carried_receipt(response: object, issued: Mapping[str, object] | None) -> object:
    if issued is not None and receipt_route(response) == "plain":
        return issued
    return response


def _scope_receipt(response: object) -> dict[str, object]:
    if not isinstance(response, Mapping) or authority_unavailable(response):
        raise _reject(response)
    return _project(response, "route")


def wrapper_scope(
    command: str, core: str, directory: Path, *, workspace: Path, cwd: Path, home: Path | None, receipt: object
) -> tuple[Path, str]:
    from ..native_restricted_pytest import restricted_native

    reply = restricted_native(
        "contained_scope_receipt",
        {
            "command": command,
            "core": core,
            "directory": directory,
            "workspace": workspace,
            "cwd": cwd,
            "home": home,
            "scope": "wrapper",
            "receipt": _scope_receipt(receipt),
        },
        dict,
    )
    root, action = reply.get("workspace"), reply.get("action")
    if (
        set(reply) != {"workspace", "action"}
        or not isinstance(root, str)
        or not Path(root).is_absolute()
        or "\x00" in root
        or not isinstance(action, str)
        or action not in ("workspace", "core", "wrapped")
    ):
        raise _reject()
    return Path(root), action


def directory_plan(
    payload: dict[str, object], *, receipt: object, workspace: Path, home: Path | None
) -> tuple[Path, bool, dict[str, object], dict[str, object]]:
    """Decode both authorization forms from one native directory resolution."""
    from ..native_restricted_pytest import restricted_native

    source = payload.get("tool_input")
    if (
        not isinstance(source, dict)
        or not isinstance(source.get("cwd"), str)
        or "toolInput" in payload
        or "arguments" in payload
    ):
        raise _reject()
    answer = restricted_native(
        "contained_scope_receipt",
        {
            "scope": "directory",
            "receipt": _scope_receipt(receipt),
            "cwd": source.get("cwd"),
            "command": source.get("command"),
            "workspace": workspace,
            "home": home,
        },
        dict,
    )
    root, retry, command = answer.get("root"), answer.get("reauthorize_root"), answer.get("command")
    if (
        set(answer) != {"root", "reauthorize_root", "command"}
        or not isinstance(root, str)
        or not Path(root).is_absolute()
        or "\x00" in root
        or not isinstance(retry, bool)
        or not isinstance(command, str)
        or not command
        or "\x00" in command
    ):
        raise _reject()
    rest = {key: value for key, value in source.items() if key != "cwd"}
    rooted = {**payload, "cwd": root, "tool_input": rest}
    changed = {**payload, "tool_input": {**rest, "command": command}}
    return Path(root), retry, rooted, changed


class PlanBudget:
    """Start once at the first plan, including across wrapper recursion."""

    deadline: float | None = None

    def remaining_deadline(self) -> float:
        now = time.monotonic()
        if self.deadline is None:
            self.deadline = now + 9.0
        if now >= self.deadline:
            raise _reject()
        return self.deadline


class AuthorizationPlan(NamedTuple):
    command: str
    directories: list[str | None]
    mode: str
    role: str
    carry: bool


def authorization_plan(
    operation: str, command: tuple[str, ...] | list[str], *, budget: PlanBudget | None = None, **fields: object
) -> AuthorizationPlan:
    from ..mdm.runtime_request import runtime_answer
    from ..native_restricted_pytest import bound_contained_steps

    budget = budget or PlanBudget()
    deadline = budget.remaining_deadline()
    request = {"operation": operation, "command": tuple(command), **fields}
    result = runtime_answer(
        "contained-authorization-plan-v1",
        "contained-authorization-plan",
        request,
        output_limit=2 * 1024 * 1024,
        deadline=deadline,
        allow_bundled_helper=True,
        bounded_input=True,
    )
    budget.remaining_deadline()
    if not result or set(result) != {"command", "directories", "receipt"}:
        raise _reject()
    try:
        steps = bound_contained_steps(request, result, deadline=deadline)
    except RestrictedPytestError as error:
        raise _reject() from error
    budget.remaining_deadline()
    text, directories = result.get("command"), result.get("directories")
    mode, role, carry = steps.get("mode"), steps.get("role"), steps.get("carry")
    if (
        set(steps) != {"count", "mode", "role", "carry"}
        or not isinstance(text, str)
        or not text
        or "\x00" in text
        or not isinstance(directories, list)
        or not 1 <= len(directories) <= 3
        or type(steps["count"]) is not int
        or steps["count"] != len(directories)
        or not isinstance(mode, str)
        or mode != result.get("receipt")
        or mode not in ("live", "carry", "anchor", "anchor_required")
        or (operation != "runner" and mode != "live")
        or operation not in ("runner", "capability", "anchor", "literal")
        or not isinstance(role, str)
        or role != ("capability" if operation == "capability" else "planned")
        or not isinstance(carry, bool)
        or carry != (mode == "carry")
    ):
        raise _reject()
    return AuthorizationPlan(text, directories, mode, role, carry)
