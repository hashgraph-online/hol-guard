"""Forward a bounded resident query and unpack the native driver's result."""

from __future__ import annotations

import time
from collections.abc import Mapping
from pathlib import Path

from .native_context import _resolve_digest_home, ensure_resident_prerequisite
from .native_execution import _resident_request
from .native_stdio import resident_exchange

_PLAN = {
    "feature": "resident-query-driver-v1",
    "command": ["resident-query-driver", "--stdio"],
    "max_frame": 4 * 1024 * 1024,
    "reply_limit": 4 * 1024 * 1024,
    "request": "send",
    "result": "result",
}


class ResidentQueryError(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ResidentQueryValidationError(ValueError):
    """The selected owner refused the supplied facts."""


def resident_query(kind: str, fields: Mapping[str, object], *, guard_home: Path | None) -> dict[str, object]:
    deadline = time.monotonic() + 5.0
    try:
        home = _resolve_digest_home(guard_home)
    except (OSError, RuntimeError, ValueError):
        raise ResidentQueryError("native_hook_artifact_compose_home_unbound") from None
    unavailable = "native_hook_artifact_compose_unavailable"
    if not ensure_resident_prerequisite(home):
        raise ResidentQueryError(unavailable)
    try:
        reply = resident_exchange(_PLAN, {"kind": kind, "fields": dict(fields)}, home, deadline, _resident_request)
    except (OSError, RuntimeError, TypeError, ValueError):
        raise ResidentQueryError(unavailable) from None
    if reply is None:
        raise ResidentQueryError(unavailable)
    if "validation" in reply:
        raise ResidentQueryValidationError(reply["validation"])
    if not isinstance(payload := reply.get("payload"), dict):
        raise ResidentQueryError(reply.get("error", unavailable))
    return payload
