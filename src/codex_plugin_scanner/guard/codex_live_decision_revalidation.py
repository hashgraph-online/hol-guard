"""Bind live Codex completion to the exact action and current policy result."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import cast

from .mdm.runtime_request import _STATUS_TIMEOUT_SECONDS
from .native_guard_store import GUARD_STORE_MAX_REQUEST_BYTES
from .native_hook_adapter import (
    _INVALID,
    _MAX_PLAIN_BYTES,
    _MAX_PLAIN_CHARS,
    _TRANSPORT,
    _WIRE,
    NativeHookAdapterError,
    _call,
    _envelope_builder,
    _host_facts,
)
from .native_hook_adapter import (
    _REQUEST_TOO_LARGE as _REQUEST_TOO_LARGE,
)
from .native_hook_artifact_compose import NativeHookComposeError, _answer_valid, native_hook_compose
from .native_resident_decision import OrderedJson
from .native_runtime import native_bundled_helper_status, native_runtime_status
from .native_runtime_values import NativeRuntimeStatus

FreshHookReviewer = Callable[
    [dict[str, object], Path | None, str | None, str | None],
    Mapping[str, object] | None,
]
_CHUNK_CHARS = _WIRE["chunk_chars"]
_LIVE = _TRANSPORT["live"]
_PROJECTION_FEATURE = _LIVE["projection"]
_INPUT_FEATURE = _LIVE["input"]
_INPUT_COMPATIBILITY_CODES = frozenset(_LIVE["split_on"])


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _mapping(value: object) -> dict[str, object] | None:
    return dict(cast(Mapping[str, object], value)) if isinstance(value, Mapping) else None


def codex_live_store_input(
    payload: Mapping[str, object], *, home_dir: Path | None, native_context: object = None
) -> dict[str, object] | None:
    """Forward the original input and caller context to the native store."""
    raw = payload.get("hook_input")
    if not isinstance(raw, str):
        return None
    home = None if home_dir is None else str(home_dir)
    if (
        home is not None
        and isinstance(native_context, dict)
        and native_context.get("home_dir") == home
        and "path_env" in native_context
        and isinstance(native_context.get("host"), dict)
    ):
        return {
            "hook_input": raw,
            "home_dir": home,
            "path_env": native_context["path_env"],
            "host": native_context["host"],
        }
    if len(raw) > _MAX_PLAIN_BYTES:
        return None
    try:
        if len(raw.encode()) > _MAX_PLAIN_BYTES:
            return None
        request: dict[str, object] = {
            "hook_input": raw,
            "home_dir": home,
            "path_env": os.environ.get("PATH") or None,
            "host": _host_facts(),
        }
        json.dumps(request, ensure_ascii=False).encode()
    except ValueError:
        return None
    return request if len(json.dumps(request)) < GUARD_STORE_MAX_REQUEST_BYTES - _LIVE["reserve"] else None


def _input_client(feature: str) -> NativeRuntimeStatus:
    deadline = time.monotonic() + _STATUS_TIMEOUT_SECONDS
    status = native_runtime_status(deadline_monotonic=deadline)
    if (
        status.available
        and status.compatible
        and status.identity is not None
        and status.capabilities is not None
        and feature not in status.capabilities.features
        and status.manifest is None
    ):
        return native_bundled_helper_status(deadline_monotonic=deadline)
    return status


def _native_input(
    facts: dict[str, object],
    hook_input: str,
    *,
    workspace: Path | None,
    home_dir: Path,
    guard_home: Path | None,
) -> tuple[dict[str, object] | None, dict[str, object] | None] | None:
    if len(hook_input) > _MAX_PLAIN_CHARS and len(hook_input.encode("utf-8", "replace")) > _MAX_PLAIN_BYTES:
        return None
    status = _input_client(_INPUT_FEATURE)
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or _INPUT_FEATURE not in status.capabilities.features
    ):
        return None
    build = _envelope_builder(
        "codex",
        "PreToolUse",
        {},
        lambda adapter: {"kind": "codex_live_precheck", "adapter": adapter, "facts": facts, "hook_input": hook_input},
        workspace=workspace,
        home_dir=home_dir,
    )
    try:
        answer = _call(
            build,
            guard_home=guard_home,
            deadline=None,
            shape="json",
            runtime_status=status,
            required_feature=_INPUT_FEATURE,
            operation="codex_live_input",
        )
    except NativeHookAdapterError as error:
        if error.code in _INPUT_COMPATIBILITY_CODES:
            return None
        raise
    return _unpack_native_input(answer)


def _unpack_native_input(answer: object) -> tuple[dict[str, object] | None, dict[str, object] | None]:
    if answer == {"hook_payload": None}:
        return None, None
    if not isinstance(answer, dict) or set(answer) != {"precheck", "hook_payload"}:
        raise NativeHookAdapterError(_INVALID)
    precheck = answer["precheck"]
    wire = answer["hook_payload"]
    if not isinstance(precheck, dict) or (wire is not None and not isinstance(wire, list)):
        raise NativeHookAdapterError(_INVALID)
    try:
        payload = OrderedJson(_WIRE).untag(wire)
    except ValueError:
        raise NativeHookAdapterError(_INVALID) from None
    if payload is not None and not isinstance(payload, dict):
        raise NativeHookAdapterError(_INVALID)
    return cast("dict[str, object] | None", payload), cast("dict[str, object]", precheck)


def _project_input(
    hook_input: str,
    *,
    guard_home: Path | None,
    workspace: Path | None = None,
    home_dir: Path | None = None,
    facts: dict[str, object] | None = None,
) -> tuple[dict[str, object] | None, dict[str, object] | None]:
    """Request a payload for a signed review or split a large native precheck."""
    build = _envelope_builder(
        "codex",
        "PreToolUse",
        {},
        lambda adapter: {
            "kind": "codex_live_projection",
            "adapter": adapter if facts is not None else None,
            "hook_input": [hook_input[i : i + _CHUNK_CHARS] for i in range(0, len(hook_input), _CHUNK_CHARS)],
        },
        workspace=workspace,
        home_dir=home_dir,
    )
    answer = _call(
        build,
        guard_home=guard_home,
        deadline=None,
        shape="json",
        runtime_status=_input_client(_PROJECTION_FEATURE),
        required_feature=_PROJECTION_FEATURE,
        operation="codex_live_input",
    )
    if answer == {"hook_payload": None}:
        return None, None
    keys = {"hook_payload"} if facts is None else {"hook_event_name", "fresh_envelope"}
    if not isinstance(answer, dict) or set(answer) != keys:
        raise NativeHookAdapterError(_INVALID)
    if facts is None:
        payload, _ = _unpack_native_input({"precheck": {}, "hook_payload": answer["hook_payload"]})
        return payload, None
    if not isinstance(answer["fresh_envelope"], dict):
        raise NativeHookAdapterError(_INVALID)
    precheck = native_hook_compose(
        "codex_live_allow_precheck",
        {**facts, "hook_event_name": answer["hook_event_name"], "fresh_envelope": answer["fresh_envelope"]},
        guard_home=guard_home,
    )
    if precheck.get("review_required") is not True:
        return None, precheck
    # Fetch the original payload separately so large commands fit the response cap.
    payload, _ = _project_input(hook_input, guard_home=guard_home)
    return payload, precheck


def review_codex_live_allow(
    request: object,
    payload: Mapping[str, object],
    *,
    home_dir: Path,
    guard_home: Path | None = None,
    reviewer: FreshHookReviewer,
    previous: object = None,
    request_id: str | None = None,
    authority_resolved: bool = False,
    prepared: Mapping[str, object] | None = None,
) -> dict[str, object] | None:
    """Run a fresh review after the resident binds the original action.

    The resident supplies any claim for the exact approved action. The
    returned worker response goes to the resident for settlement.
    """

    hook_input = payload.get("hook_input")
    if not isinstance(hook_input, str):
        return None
    facts: dict[str, object] | None
    if prepared is not None and "precheck" in prepared:
        projection = _mapping(prepared["precheck"])
        if projection is None:
            return None
        facts = _mapping(projection.get("facts"))
        if (
            facts is None
            or facts.get("request_id") != request_id
            or facts.get("authority_resolved") is not authority_resolved
        ):
            return None
        workspace_value = projection.get("workspace")
        if workspace_value is not None and not isinstance(workspace_value, str):
            return None
    else:
        request_mapping = _mapping(request) or {}
        previous_mapping = _mapping(previous) or {}
        workspace_value = request_mapping.get("workspace")
        facts = {
            "resolution_action": _text(request_mapping.get("resolution_action")),
            "artifact_hash": _text(request_mapping.get("artifact_hash")),
            "row_request_id": _text(request_mapping.get("request_id")),
            "stored_envelope": _mapping(request_mapping.get("action_envelope_json")),
            "previous_resolution_action": _text(previous_mapping.get("resolution_action")),
            "previous_status": _text(previous_mapping.get("status")),
            "request_id": request_id,
            "authority_resolved": authority_resolved,
            "hook_event_name": None,
            "fresh_envelope": None,
        }
    workspace = Path(workspace_value) if isinstance(workspace_value, str) and workspace_value else None
    try:
        if prepared is not None and "original_input" in prepared:
            native_input = _unpack_native_input(prepared["original_input"])
        else:
            native_input = _native_input(
                facts, hook_input, workspace=workspace, home_dir=home_dir, guard_home=guard_home
            )
        if native_input is None:
            native_input = _project_input(
                hook_input, facts=facts, workspace=workspace, home_dir=home_dir, guard_home=guard_home
            )
        hook_payload, precheck = native_input
    except (NativeHookAdapterError, NativeHookComposeError, ValueError):
        return None
    if hook_payload is None or precheck is None or precheck.get("review_required") is not True:
        return None
    if not _answer_valid("codex_live_allow_precheck", precheck):
        return None

    claimed_saved_allow_hash = _text(precheck.get("claimed_saved_allow_hash"))
    claimed_approval_request_id = _text(precheck.get("claimed_approval_request_id"))
    try:
        return _mapping(reviewer(hook_payload, workspace, claimed_saved_allow_hash, claimed_approval_request_id))
    except Exception:
        return None


__all__ = ["FreshHookReviewer", "codex_live_store_input", "review_codex_live_allow"]
