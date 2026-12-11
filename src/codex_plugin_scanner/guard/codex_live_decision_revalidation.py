"""Bind live Codex completion to the exact action and current policy result."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import cast

from .mdm.runtime_request import _STATUS_TIMEOUT_SECONDS, runtime_offers
from .native_guard_store import GUARD_STORE_MAX_REQUEST_BYTES
from .native_hook_adapter import (
    _INVALID,
    _MAX_PLAIN_BYTES,
    _MAX_PLAIN_CHARS,
    _REQUEST_TOO_LARGE,
    NativeHookAdapterError,
    _call,
    _envelope_builder,
)
from .native_hook_adapter_wire import _Tagger, _UnrepresentableError
from .native_hook_artifact_compose import NativeHookComposeError, _answer_valid, native_hook_compose
from .native_runtime import native_runtime_status

FreshHookReviewer = Callable[
    [dict[str, object], Path | None, str | None, str | None],
    Mapping[str, object] | None,
]
_PRECHECK_FEATURE = "hook-adapter-codex-live-precheck-v1"
_INPUT_FEATURE = "hook-adapter-codex-live-input-v1"
_INPUT_COMPATIBILITY_CODES = frozenset(
    {_REQUEST_TOO_LARGE, "native_hook_adapter_raw_input_unrepresentable", "native_hook_adapter_response_too_large"}
)


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _mapping(value: object) -> dict[str, object] | None:
    return dict(cast(Mapping[str, object], value)) if isinstance(value, Mapping) else None


def _hook_payload(payload: Mapping[str, object]) -> dict[str, object] | None:
    raw_hook_input = payload.get("hook_input")
    if not isinstance(raw_hook_input, str):
        return None
    try:
        decoded = cast(object, json.loads(raw_hook_input))
    except json.JSONDecodeError:
        return None
    return cast(dict[str, object], decoded) if isinstance(decoded, dict) else None


def codex_live_store_input(payload: Mapping[str, object], *, home_dir: Path) -> dict[str, object] | None:
    """Carry the original input into the store that reads the approved action."""
    raw = payload.get("hook_input")
    if not isinstance(raw, str) or len(raw) > _MAX_PLAIN_BYTES:
        return None
    build = _envelope_builder(
        "codex",
        "PreToolUse",
        {},
        lambda adapter: {"adapter": adapter, "hook_input": raw},
        workspace=None,
        home_dir=home_dir,
    )
    try:
        if len(raw.encode()) > _MAX_PLAIN_BYTES:
            return None
        built = build(False)
        if built is None:
            return None
        request, _ = built
        json.dumps(request, ensure_ascii=False).encode()
    except (NativeHookAdapterError, ValueError):
        return None
    return request if len(json.dumps(request)) < GUARD_STORE_MAX_REQUEST_BYTES - 64 * 1024 else None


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
    status = native_runtime_status(deadline_monotonic=time.monotonic() + _STATUS_TIMEOUT_SECONDS)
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
        payload = _Tagger().untag(wire)
    except _UnrepresentableError:
        raise NativeHookAdapterError(_INVALID) from None
    if payload is not None and not isinstance(payload, dict):
        raise NativeHookAdapterError(_INVALID)
    return cast("dict[str, object] | None", payload), cast("dict[str, object]", precheck)


def _native_precheck(
    facts: dict[str, object],
    hook_payload: dict[str, object],
    *,
    workspace: Path | None,
    home_dir: Path,
    guard_home: Path | None,
) -> dict[str, object] | None:
    if not runtime_offers(_PRECHECK_FEATURE):
        return None
    build = _envelope_builder(
        "codex",
        "PreToolUse",
        hook_payload,
        lambda adapter: {"kind": "codex_live_precheck", "adapter": adapter, "facts": facts},
        workspace=workspace,
        home_dir=home_dir,
    )
    try:
        answer = _call(build, guard_home=guard_home, deadline=None, shape="json")
    except NativeHookAdapterError as error:
        if error.code == _REQUEST_TOO_LARGE:
            # The two older native calls can carry the row and hook separately.
            return None
        raise
    if not isinstance(answer, dict) or not _answer_valid("codex_live_allow_precheck", answer):
        raise NativeHookAdapterError("native_hook_adapter_payload_invalid")
    return cast(dict[str, object], answer)


def _prior_native_precheck(
    facts: dict[str, object],
    hook_payload: dict[str, object],
    *,
    workspace: Path | None,
    home_dir: Path,
    guard_home: Path | None,
) -> dict[str, object]:
    # The CLI facade imports the daemon routes. Defer it until request handling.
    from .cli.commands_support_hook_payload import _action_envelope_json, _hook_action_envelope

    envelope = _hook_action_envelope(
        harness="codex", payload=hook_payload, home_dir=home_dir, workspace=workspace, guard_home=guard_home
    )
    return native_hook_compose(
        "codex_live_allow_precheck",
        {
            **facts,
            "hook_event_name": _text(hook_payload.get("hook_event_name")),
            "fresh_envelope": _mapping(_action_envelope_json(envelope)),
        },
        guard_home=guard_home,
    )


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
            hook_payload = _hook_payload(payload)
            if hook_payload is None:
                return None
            precheck = _native_precheck(
                facts, hook_payload, workspace=workspace, home_dir=home_dir, guard_home=guard_home
            )
            if precheck is None:
                precheck = _prior_native_precheck(
                    facts, hook_payload, workspace=workspace, home_dir=home_dir, guard_home=guard_home
                )
        else:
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


def legacy_live_allow_authorized(fresh_review: Mapping[str, object] | None, guard_home: Path | None) -> bool:
    """Settle a fresh review on a resident that cannot complete it in one call."""
    if fresh_review is None:
        return False
    try:
        settled = native_hook_compose(
            "codex_live_allow_settle",
            {"fresh_review": _mapping(fresh_review)},
            guard_home=guard_home,
        )
    except NativeHookComposeError:
        return False
    return settled.get("fresh_allow_authorized") is True


__all__ = ["FreshHookReviewer", "codex_live_store_input", "legacy_live_allow_authorized", "review_codex_live_allow"]
