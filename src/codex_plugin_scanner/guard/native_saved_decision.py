"""Supply store evidence requested by the native saved decision renderer."""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

from .native_execution import _matches_variant
from .native_hook_availability import offline_availability
from .native_payload_facts import project_fact_inputs

if TYPE_CHECKING:
    from .store_policy import PolicyLookupEvidence

_EXACT = offline_availability()["pre_tool"]["exact"]
_TRANSPORT = offline_availability()["resident_transport"]["render"]
_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class NativeExactCommandBlockResult:
    response: dict[str, object] | None
    facts_available: bool
    command_available: bool
    failure_code: str | None = None


def native_exact_command_block_response(
    store: object,
    *,
    harness: str,
    command: str | None,
    native_result: Mapping[str, object],
    workspace: Path | None,
    edge_hint: object = None,
    deadline: float | None = None,
) -> dict[str, object] | None:
    if not _EXACT["command"][int(command is not None)][int(edge_hint is False)]:
        return None
    selector = {**_EXACT["request"], "command": command, "edge_hint": edge_hint}
    result = _saved_approval_response(store, harness, native_result, workspace, deadline, selector)
    return result if isinstance(result, dict) else None


def native_allowed_exact_command_block_response(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    native_result: Mapping[str, object],
    workspace: Path | None,
    edge_hint: object = None,
    deadline: float | None = None,
) -> NativeExactCommandBlockResult:
    selector = {**_EXACT["request"], "payload": project_fact_inputs(payload, harness=harness), "edge_hint": edge_hint}
    result = _saved_approval_response(
        store, harness, native_result, workspace, deadline, selector, render_kind=_EXACT["kind"]
    )
    if isinstance(result, NativeExactCommandBlockResult):
        return result
    return NativeExactCommandBlockResult(None, False, False, _EXACT["missing"])


def native_saved_decision_response(
    store: object,
    *,
    harness: str,
    token: str | None,
    artifact_id: str,
    native_result: Mapping[str, object],
    workspace: Path | None,
    deadline: float | None = None,
    payload: Mapping[str, object] | None = None,
    home_dir: Path | None = None,
) -> dict[str, object] | None:
    if token is None:
        return None
    selector: dict[str, object] = {"check": "action", "artifact_id": artifact_id, "token": token}
    if payload is not None and native_result.get("reason_code") in _TRANSPORT["site_review"]:
        # The resident derives a site grant's selectors from the hook itself (BP-T065), reading
        # the launch from the hook's home when no lane binds one.
        # A hook too large to send is left out: the exact saved approval is still looked up.
        # The review counts twice, since the second request repeats it as the verdict.
        carried: dict[str, object] = {"payload": dict(payload), "review": dict(native_result)}
        if len(json.dumps([carried, carried["review"]], default=str)) <= _TRANSPORT["limits"]["*"] - 32 * 1024:
            selector.update(carried)
            if home_dir is not None:
                selector["home_dir"] = str(home_dir)
    answer = _saved_approval_response(store, harness, native_result, workspace, deadline, selector)
    return answer if isinstance(answer, dict) else None


def _saved_approval_response(
    store: object,
    harness: str,
    native_result: Mapping[str, object],
    workspace: Path | None,
    deadline: float | None,
    selector: dict[str, object],
    *,
    render_kind: str = "saved_approval",
) -> dict[str, object] | NativeExactCommandBlockResult | None:
    from .hook_review.hook_fail_closed import fail_closed_pre_tool
    from .native_hook_render import native_render_cli

    home = getattr(store, "guard_home", None)
    procure = getattr(store, "policy_lookup_evidence", None)
    if not isinstance(home, Path) or not callable(procure):
        return None
    action = native_result.get("action")
    inputs: dict[str, object] = {
        **selector,
        "guard_home": str(home),
        "workspace": str(workspace) if workspace is not None else None,
        # The preflight only reads the action type. Carry the full verdict
        # when Rust has a saved decision to evaluate or render.
        "verdict": {"action": {"action_type": action.get("action_type")}} if isinstance(action, Mapping) else {},
    }

    def request() -> dict[str, object] | None:
        rendered = native_render_cli(render_kind, harness, inputs, guard_home=home, deadline=deadline)
        return rendered[1] if rendered is not None else None

    first = answer = request()
    exact = render_kind == _EXACT["kind"]
    if exact and first is None:
        return None
    lookup = answer is not None and answer.get("needs_lookup") is True
    if (
        exact
        and lookup
        and first is not None
        and not _matches_variant(first, _EXACT["lookup"], optional=_EXACT["optional"], extensible=True)
    ):
        return None
    if lookup:
        inputs["verdict"] = dict(native_result)
        try:
            evidence = cast("PolicyLookupEvidence", procure())
        except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error) as error:
            _LOGGER.warning("Native saved decision evidence unavailable (%s)", type(error).__name__)
            inputs["evidence"] = None
        else:
            inputs["evidence"] = {
                "degraded": evidence.degraded_trust_status is not None,
                "now": evidence.now,
                "integrity_state": evidence.integrity_state,
                "integrity_key_b64": evidence.integrity_key_b64,
                "integrity_key_id": evidence.integrity_key_id,
                "local_once_integrity_key_b64": evidence.local_once_integrity_key_b64,
                "local_once_integrity_key_id": evidence.local_once_integrity_key_id,
            }
        answer = request()
    if exact and first is not None:
        if answer is not None and _matches_variant(answer, _EXACT["fields"], extensible=True):
            facts = answer["facts_available"] is True
            command = answer["command_available"] is True
            value = cast("dict[str, object] | None", answer["value"])
            required = _EXACT["required"][int(selector.get("edge_hint") is True)][int(lookup)]
            routes = _EXACT["terminal"][int(required)][int(facts)][int(command)]
            route = routes[int(value is not None)]
            expired = deadline is not None and time.monotonic() >= deadline
            if _EXACT["accept"][int("completion" in answer)][int(expired)] and answer.get("completion", route) == route:
                if route in _EXACT["completed"]:
                    return NativeExactCommandBlockResult(value, facts, command)
                return NativeExactCommandBlockResult(None, facts, command, route)
        fallback = fail_closed_pre_tool(harness, guard_home=home, deadline=deadline)
        return NativeExactCommandBlockResult(
            fallback, first.get("facts_available") is True, first.get("command_available") is True
        )
    if answer is None:
        return fail_closed_pre_tool(harness, guard_home=home, deadline=deadline)
    value = answer.get("value")
    return dict(value) if isinstance(value, dict) else None
