"""Deterministic responses when the resident cannot identify a hook event.

Structured-output helpers in this module are outage-only adapters. The normal
structured-output decision is made by the Rust edge from its authenticated
direct-lane binding.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING, cast

from ..native_hook_availability import standalone_unavailable_event
from ..native_hook_render import (
    availability_harness_response,
    canonical_hook_event_name,
    native_render_cli,
    native_unavailable_event_response,
)
from ..native_post_tool_evidence import POST_TOOL_EVIDENCE_ACK_FEATURE
from ..native_runtime import native_runtime_status

if TYPE_CHECKING:
    from .hook_worker import HookWorker

_PERMISSION_PASSTHROUGH_HARNESSES = frozenset({"codex", "copilot", "devin", "zcode", "muse"})
MEDIATION_FIELD = "structured_content_mediation"
_MEDIATION_SCHEMA = "guard-structured-content-mediation.v1"
_PI_ALIASES = {"pi-agent": "pi", "pi-coding-agent": "pi", "oh-my-pi": "omp"}


def legacy_worker_route(harness: str, event: str, payload: Mapping[str, object]) -> str:
    """Keep worker routing compatible with a peer that sends no Rust route."""
    stripped_harness = harness.strip().lower()
    canonical_harness = stripped_harness.replace("_", "-")
    tool_name = payload.get("tool_name")
    if (
        canonical_harness == "claude-code"
        and event.strip().lower().replace("_", "") == "posttooluse"
        and isinstance(tool_name, str)
        and tool_name.strip().lower() == "askuserquestion"
    ):
        return "claude_question"
    if (
        event in {"PermissionRequest", "copilotPermissionRequest"}
        and canonical_harness in _PERMISSION_PASSTHROUGH_HARNESSES
    ):
        return "permission_passthrough"
    if event == "PreToolUse" and stripped_harness == "cursor":
        return "cursor_pretool"
    return "hook_review"


def withholds_structured_destination(*, harness: str, event_name: str) -> bool:
    """Identify which adapters need the fixed response during a full outage."""

    normalized = harness.strip().lower().replace("_", "-")
    return event_name == "PostToolUse" and _PI_ALIASES.get(normalized, normalized) in {"pi", "omp"}


def _withheld() -> dict[str, object]:
    return {
        "schema": _MEDIATION_SCHEMA,
        "action": "withhold",
        "reason_code": "structured_native_edge_unavailable",
    }


def withhold_structured_destination(response: dict[str, object]) -> dict[str, object]:
    """Fixed adapter response for an unreachable native authority."""

    return {**response, MEDIATION_FIELD: _withheld()}


def structured_outage_overlay(
    *,
    harness: str,
    event_name: str,
    guard_home: Path,
    deadline: float | None,
    load_config: object | None = None,
    projection: object = None,
) -> dict[str, object]:
    # Let the resident choose the harness alias and event disposition. The
    # Python alias table remains only as the compatibility fallback when the
    # resident cannot answer at all.
    withhold = withhold_structured_destination({})
    if deadline is not None and monotonic() >= deadline:
        return withhold if withholds_structured_destination(harness=harness, event_name=event_name) else {}
    if isinstance(projection, dict):
        rendered = ("document", projection)
    else:
        try:
            rendered = native_render_cli(
                "structured_outage",
                harness,
                {"event_name": event_name},
                guard_home=guard_home,
                deadline=deadline,
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            rendered = None
    if deadline is not None and monotonic() >= deadline:
        native_overlay = rendered[1] if rendered is not None and rendered[0] == "document" else None
        if native_overlay:
            return withhold
        return withhold if withholds_structured_destination(harness=harness, event_name=event_name) else {}
    if rendered is not None and rendered[0] == "document":
        overlay = rendered[1]
        if overlay is not None and not overlay:
            native_status = rendered[2] if len(rendered) > 2 else None
            # Preserve the local GuardConfig floor for an explicitly absent
            # machine policy. Rust owns native authority status, while this
            # compatibility check keeps a configured local managed policy
            # fail-closed when the native loader cannot see it yet.
            if native_status == "absent" and callable(load_config):
                try:
                    configured = load_config()
                    if getattr(configured, "managed_policy", None) is not None:
                        return withhold
                except Exception:
                    return withhold
            return {}
        if overlay is not None and overlay != withhold:
            return withhold
        if overlay == withhold:
            return withhold
    if withholds_structured_destination(harness=harness, event_name=event_name):
        return withhold
    return {}


def unavailable_event_response(
    worker: HookWorker,
    *,
    payload: dict[str, object],
    harness: str,
    guard_home: Path,
    workspace: Path | None,
    deadline: float | None,
) -> dict[str, object]:
    """Return a fail-safe response after the resident misses event identity."""

    capabilities = native_runtime_status(deadline_monotonic=deadline).capabilities
    # Capable writers get one ordered submission after event identification.
    # Keep the renderer read-only so a lost rendering reply cannot replay discovery.
    render_records_activity = capabilities is None or POST_TOOL_EVIDENCE_ACK_FEATURE not in capabilities.features
    try:
        native = native_unavailable_event_response(
            payload,
            harness,
            guard_home=guard_home,
            deadline=deadline,
            record_post_tool_activity=render_records_activity,
            include_structured_outage=True,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        native = None
    if native is None:
        try:
            native = standalone_unavailable_event(payload, harness, deadline=deadline)
        except (OSError, RuntimeError, TypeError, ValueError):
            native = None
    if native is not None:
        native_event = native.get("event_name")
        native_response = native.get("response")
        if isinstance(native_event, str) and isinstance(native_response, dict):
            if native_event in {"PostToolUse", "PostToolUseFailure"} and native.get("activity_recorded") is not True:
                worker._record_post_tool_activity(
                    harness=harness,
                    payload=payload,
                    event=native_event,
                )
            return worker._apply_structured_unavailable_overlay(
                cast("dict[str, object]", native_response),
                harness=harness,
                event_name=native_event,
                guard_home=guard_home,
                workspace=workspace,
                deadline=deadline,
                projection=native.get("structured_outage"),
            )

    # A missing renderer leaves only the bounded compatibility response. This
    # path is itself fail-closed and cannot claim that evidence was recorded.
    fallback_event = canonical_hook_event_name(payload, guard_home=guard_home, deadline=deadline)
    if fallback_event in {"PostToolUse", "PostToolUseFailure"}:
        worker._record_post_tool_activity(
            harness=harness,
            payload=payload,
            event=fallback_event,
        )
    normalized_harness = harness.strip().lower().replace("_", "-")
    if fallback_event == "PermissionRequest":
        if normalized_harness == "claude-code":
            return {
                "guard_permission_passthrough": True,
                "hookSpecificOutput": {"hookEventName": "PermissionRequest"},
            }
        if normalized_harness in _PERMISSION_PASSTHROUGH_HARNESSES:
            return {"hookSpecificOutput": {"hookEventName": "PermissionRequest"}}
    response = availability_harness_response(
        harness=harness,
        event_name=fallback_event,
        reason_code={
            "PreToolUse": "native_pre_tool_unavailable",
            "PostToolUse": "native_post_tool_unavailable",
        }.get(fallback_event, "native_hook_event_unavailable"),
        reason="HOL Guard could not check this action right now. Retry the same action once.",
        guard_home=guard_home,
        deadline=deadline,
    )
    return worker._apply_structured_unavailable_overlay(
        response,
        harness=harness,
        event_name=fallback_event,
        guard_home=guard_home,
        workspace=workspace,
        deadline=deadline,
    )
