"""Opt-in Codex binding capture, served by the native runtime.

The capture is private evidence that binds Codex hook ingress to a Rust
native-edge receipt. It never authenticates ingress and never takes part in a
hook decision. The runtime owns the marker, the per-run key, every keyed
fingerprint, the sealed receipt and the output file; this module only forwards
JSON text for diagnostic initialization and joins.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final
from uuid import uuid4

BINDING_CAPTURE_FEATURE: Final = "codex-binding-capture-v1"
_REQUEST_SCHEMA: Final = "guard-codex-binding-capture-request.v1"
_RESULT_SCHEMA: Final = "guard-codex-binding-capture-result.v1"
_MAX_TEXT_BYTES: Final = 65536
_TIMEOUT_SECONDS: Final = 2.0
_JOIN_PROBE_RECORDS: Final = 129
# One join row may exceed the 64 KiB capture ceiling so the runtime can return
# record_size. The row still has to fit inside the 256 KiB request cap.
_JOIN_RECORD_BYTES: Final = 256 * 1024 - 8192
_canonical_request_sha256: Callable[[dict[str, object]], str] | None = None
ensure_resident_prerequisite: Callable[[Path], bool] | None = None
_resident_request: Callable[..., dict[str, object] | None] | None = None


def _bind_runtime_imports() -> tuple[
    Callable[[dict[str, object]], str],
    Callable[[Path], bool],
    Callable[..., dict[str, object] | None],
]:
    """Import the resident client only after a caller has decided to exchange."""

    global _canonical_request_sha256, ensure_resident_prerequisite, _resident_request
    if _canonical_request_sha256 is None:
        from .native_context import _canonical_request_sha256 as digest

        _canonical_request_sha256 = digest
    if ensure_resident_prerequisite is None:
        from .native_context import ensure_resident_prerequisite as prepare

        ensure_resident_prerequisite = prepare
    if _resident_request is None:
        from .native_execution import _resident_request as request

        _resident_request = request
    digest_fn = _canonical_request_sha256
    prepare_fn = ensure_resident_prerequisite
    request_fn = _resident_request
    if digest_fn is None or prepare_fn is None or request_fn is None:
        raise RuntimeError("binding capture runtime imports were not bound")
    return digest_fn, prepare_fn, request_fn


def _exchange(guard_home: Path, command: dict[str, object]) -> object | None:
    digest_fn, prepare_fn, request_fn = _bind_runtime_imports()
    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": f"codex-binding-capture-{uuid4().hex}",
        "guard_home": str(guard_home),
        "command": command,
    }
    try:
        digest = "sha256:" + digest_fn(request)
    except (TypeError, ValueError):
        return None
    if not prepare_fn(guard_home):
        return None
    response = request_fn(
        operation="codex_binding_capture",
        request=request,
        guard_home=guard_home,
        timeout_seconds=_TIMEOUT_SECONDS,
        required_feature=BINDING_CAPTURE_FEATURE,
        response_schema=_RESULT_SCHEMA,
        record_resilience=False,
    )
    if (
        response is None
        or response.get("schema") != _RESULT_SCHEMA
        or response.get("request_id") != request["request_id"]
        or response.get("request_sha256") != digest
        or response.get("status") != "ok"
        or response.get("code") != "ok"
    ):
        return None
    return response.get("payload")


def _contains_oversized_text(value: object, limit: int) -> bool:
    if isinstance(value, str):
        return len(value.encode("utf-8")) > limit
    if isinstance(value, Mapping):
        return any(
            _contains_oversized_text(key, limit) or _contains_oversized_text(item, limit) for key, item in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_oversized_text(item, limit) for item in value)
    return False


def _bounded_json(value: object, limit: int = _MAX_TEXT_BYTES) -> str | None:
    """Compact UTF-8 JSON, or ``None`` once the byte ceiling is crossed."""

    if _contains_oversized_text(value, limit):
        return None
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False)
    try:
        parts: list[str] = []
        size = 0
        for chunk in encoder.iterencode(value):
            size += len(chunk.encode("utf-8"))
            if size > limit:
                return None
            parts.append(chunk)
    except (TypeError, ValueError, RecursionError):
        return None
    return "".join(parts)


def initialize_capture_marker(
    guard_home: Path,
    *,
    run_id: str,
    expires_at: int,
    max_records: int | None = None,
    max_bytes: int | None = None,
) -> dict[str, object] | None:
    """Explicitly create one private v2 marker; the key stays in the runtime.

    Returns the session metadata (run id, key id, expiry and limits), never the
    key itself, or ``None`` when the runtime refused or is unavailable.
    """

    if os.name == "nt" or not guard_home.is_absolute():
        return None
    command: dict[str, object] = {"kind": "init_marker", "run_id": run_id, "expires_at": expires_at}
    command["max_records"] = max_records
    command["max_bytes"] = max_bytes
    payload = _exchange(guard_home, command)
    session = payload.get("session") if isinstance(payload, Mapping) else None
    return dict(session) if isinstance(session, Mapping) else None


def join_binding_records(guard_home: Path, records: list[object]) -> dict[str, object] | None:
    """Join capture rows with the marker's key, returning the runtime verdict."""

    if os.name == "nt" or not guard_home.is_absolute():
        return None
    encoded: list[str] = []
    encoded_bytes = 0
    for record in records:
        if len(encoded) >= _JOIN_PROBE_RECORDS:
            break
        text = _bounded_json(record, _JOIN_RECORD_BYTES)
        if text is None:
            return None
        encoded.append(text)
        encoded_bytes += len(text.encode("utf-8"))
        if encoded_bytes > _MAX_TEXT_BYTES:
            break
    payload = _exchange(guard_home, {"kind": "join", "records": encoded})
    result = payload.get("result") if isinstance(payload, Mapping) else None
    return dict(result) if isinstance(result, Mapping) else None
