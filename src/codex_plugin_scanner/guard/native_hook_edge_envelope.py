"""Encode the daemon hook request for native envelope materialization."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .native_payload_facts import HOOK_EXECUTION_ENVIRONMENT_KEY
from .native_stdio import NestedExchange, Responder, driver_exchange

_MAX_REQUEST_BYTES = 6 * 1024 * 1024


def edge_projection(
    request: dict[str, object],
    nested: NestedExchange | None,
    deadline: float | None,
    respond: Responder = lambda _: None,
) -> dict[str, Any]:
    from .native_hook_direct import _DRIVER

    limit = deadline if deadline is not None else time.monotonic() + 5
    return driver_exchange(_DRIVER, limit, request, respond, nested=nested) or {}


def _encode_hook_envelope(
    *,
    payload: dict[str, object],
    harness: str,
    event: str,
    guard_home: Path,
    home_dir: Path,
    cwd: Path | None,
    snapshot: Mapping[str, object],
    nested: NestedExchange | None = None,
    deadline: float | None = None,
    **fields: object,
) -> bytes | None:
    """Keep the raw payload's key order and number spelling out of the planning RPC."""
    raw = encode_payload(payload)
    if raw is None:
        return None
    context = payload.get(HOOK_EXECUTION_ENVIRONMENT_KEY)
    inputs = {
        **fields,
        "payload_bytes": len(raw),
        "context": context if fields.get("execution_context_supported") else None,
        "cwd": str(cwd) if cwd is not None else None,
        "home_dir": str(home_dir),
        "guard_home": str(guard_home),
        "snapshot": {key: snapshot.get(key) for key in ("generation", "policy_digest", "runtime_identity")},
        "harness": harness,
        "event": event,
    }
    request: dict[str, object] = {"envelope": inputs}
    try:
        plan = edge_projection(request, nested, deadline)
        return join_frame(plan, raw)
    except (TypeError, ValueError, RuntimeError, OSError):
        return None


def encode_payload(payload: dict[str, object]) -> bytes | None:
    raw = dict(payload)
    raw.pop(HOOK_EXECUTION_ENVIRONMENT_KEY, None)
    try:
        return json.dumps(raw, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    except (TypeError, ValueError, RecursionError):
        return None


def join_frame(plan: dict[str, Any], raw: bytes | None) -> bytes | None:
    if raw is None or type(plan.get("bytes")) is not int or plan["bytes"] != len(raw):
        return None
    prefix, suffix = plan.get("prefix"), plan.get("suffix")
    if not isinstance(prefix, str) or not isinstance(suffix, str):
        return None
    encoded = b"".join((prefix.encode(), raw, suffix.encode()))
    return encoded if len(encoded) <= _MAX_REQUEST_BYTES else None
