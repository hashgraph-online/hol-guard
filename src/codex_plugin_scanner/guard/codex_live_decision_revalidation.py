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
from .native_hook_adapter import _INVALID, _MAX_PLAIN_BYTES, _TRANSPORT, _WIRE, NativeHookAdapterError, _host_facts
from .native_resident_decision import OrderedJson
from .native_stdio import session

FreshHookReviewer = Callable[
    [dict[str, object], Path | None, str | None, str | None],
    Mapping[str, object] | None,
]
_LIVE = _TRANSPORT["live"]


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
    """Pass the native projection to a local reviewer without settling the request."""

    def fields(row: object, *keys: str) -> dict[str, object]:
        return {key: row[key] for key in keys if key in row} if isinstance(row, Mapping) else {}

    try:
        original = codex_live_store_input(payload, home_dir=home_dir)
        if original is None:
            return None
        frame = {
            "input": original,
            "request_id": request_id,
            "authority_resolved": authority_resolved,
            "prepared": fields(prepared, "precheck", "original_input"),
            "request": fields(
                request, "workspace", "resolution_action", "artifact_hash", "request_id", "action_envelope_json"
            ),
            "previous": fields(previous, "resolution_action", "status"),
        }
        result = session(
            "codex-live-session",
            time.monotonic() + _STATUS_TIMEOUT_SECONDS,
            {"review_input": frame},
            lambda _: None,
            limit=8 * 1024 * 1024,
        )
        if result is None:
            return None
        data, claims = _unpack_native_input(result["original"])
        if data is None or claims is None or claims.get("review_required") is not True:
            return None
        workspace = Path(result["workspace"]) if result["workspace"] else None
        answer = reviewer(
            data,
            workspace,
            cast("str | None", claims["claimed_saved_allow_hash"]),
            cast("str | None", claims["claimed_approval_request_id"]),
        )
        return dict(answer) if isinstance(answer, Mapping) else None
    except Exception:
        return None


__all__ = ["FreshHookReviewer", "codex_live_store_input", "review_codex_live_allow"]
