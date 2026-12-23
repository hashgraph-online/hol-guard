"""Bound setup-plan reads with local-only host display details."""

from __future__ import annotations

import json
from collections.abc import Sequence

from ..harness_context import HarnessContext
from ..native_runner_authority import (
    NativeRunnerAuthorityError,
    NativeRunnerAuthorityRefusalError,
    native_runner_authority,
)
from .claude_settings_target import claude_settings_target
from .cursor_actions import cursor_local_action_payload

_UNKNOWN_KIND = "native_runner_authority_unknown_kind"
_INVALID = "native_runner_authority_setup_preview_invalid"


def _check_document(value: object, action: str, harness: str, dry_run: bool) -> dict[str, object]:
    if (
        not isinstance(value, dict)
        or value.get("harness") != harness
        or value.get("action") != action
        or value.get("dry_run") is not dry_run
        or not isinstance(value.get("contract"), dict)
        or not isinstance(value.get("steps"), list)
        or "workspace" not in value
        or value["workspace"] is not None
    ):
        raise NativeRunnerAuthorityError(_INVALID)
    for key, expected in (
        ("settings_target", harness == "claude-code" and action in {"connect", "repair"}),
        ("cursor_action", harness == "cursor"),
    ):
        if (key in value) != expected or value.get(key) is not None:
            raise NativeRunnerAuthorityError(_INVALID)
    return value


def _with_local_display(
    plan: dict[str, object], action: str, context: HarnessContext, surface: str | None
) -> dict[str, object]:
    plan["workspace"] = str(context.workspace_dir) if context.workspace_dir is not None else None
    if "settings_target" in plan:
        plan["settings_target"] = claude_settings_target(context)
    if "cursor_action" in plan:
        plan["cursor_action"] = cursor_local_action_payload(
            action=action, surface=surface, context=context, protected_surfaces=()
        )
    return plan


def native_install_preview(
    action: str,
    harnesses: Sequence[str],
    context: HarnessContext,
    *,
    dry_run: bool,
    surface: str | None = None,
    auto_detected: bool | None = None,
) -> dict[str, object] | None:
    fields = {"action": action, "dry_run": dry_run, "targets": list(harnesses), "auto_detected": auto_detected}
    try:
        reply = native_runner_authority("harness_setup_preview", fields)
    except NativeRunnerAuthorityRefusalError as error:
        # The serving peer answered with this exact request-bound error. Do not
        # downgrade on a timeout, malformed data, or refusal by the new owner.
        if str(error) == _UNKNOWN_KIND:
            return None
        raise
    if set(reply) == {"unsupported_harness"}:
        name = reply["unsupported_harness"]
        if isinstance(name, str) and name in harnesses:
            raise ValueError(f"Unsupported harness setup contract: {name}")
    encoded = reply.get("plan_json")
    if set(reply) != {"plan_json"} or not isinstance(encoded, str):
        raise NativeRunnerAuthorityError(_INVALID)
    try:
        plan = json.loads(encoded)
    except ValueError as error:
        raise NativeRunnerAuthorityError(_INVALID) from error
    if not isinstance(plan, dict):
        raise NativeRunnerAuthorityError(_INVALID)
    if auto_detected is None:
        return _with_local_display(_check_document(plan, action, harnesses[0], dry_run), action, context, surface)
    plans = plan.get("setup_plans")
    if (
        not isinstance(plans, list)
        or len(plans) != len(harnesses)
        or plan.get("auto_detected") is not auto_detected
        or plan.get("dry_run") is not dry_run
    ):
        raise NativeRunnerAuthorityError(_INVALID)
    documents = [_check_document(row, action, name, dry_run) for row, name in zip(plans, harnesses, strict=True)]
    if len(documents) == 1:
        if plan.get("setup_plan") != documents[0] or any(plan.get(k) != v for k, v in documents[0].items()):
            raise NativeRunnerAuthorityError(_INVALID)
    elif set(plan) != {"dry_run", "setup_plans", "auto_detected"}:
        raise NativeRunnerAuthorityError(_INVALID)
    for document in documents:
        _with_local_display(document, action, context, surface)
    if len(documents) == 1:
        plan["setup_plan"] = documents[0]
        plan.update(documents[0])
    return plan
