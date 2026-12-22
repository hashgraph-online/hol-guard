"""Log why a native step produced nothing, as stable codes only.

A raised message can hold a path or command text, so none is ever written. A
caller passes codes, and an unexpected exception is named by its type and the
Guard source line that raised it.
"""

from __future__ import annotations

import re
import threading
import time
from pathlib import PurePath

from .background_diagnostics import record_background_event

_CODE = re.compile(r"[a-z][a-z0-9]*(?:[_:-][a-z0-9]+)+\Z")
_MAX_CODE = 96
_REPEAT_SECONDS = 60.0

_lock = threading.Lock()
_last: dict[tuple[str, str], float] = {}


def stable_code(value: object) -> str | None:
    """``value`` when it is shaped like one of Guard's reason codes."""

    if isinstance(value, str) and len(value) <= _MAX_CODE and _CODE.match(value):
        return value
    return None


def raised_at(error: BaseException) -> str:
    """The innermost Guard frame of ``error`` as ``file:function:line``."""

    found = "unknown"
    frame = error.__traceback__
    while frame is not None:
        code = frame.tb_frame.f_code
        path = PurePath(code.co_filename)
        if "codex_plugin_scanner" in path.parts:
            found = f"{path.name}:{code.co_name}:{frame.tb_lineno}"
        frame = frame.tb_next
    return found


def record_reason(event: str, detail: str) -> None:
    """Record ``detail``, at most once a minute for the same event and detail."""

    now = time.monotonic()
    with _lock:
        previous = _last.get((event, detail))
        if previous is not None and now - previous < _REPEAT_SECONDS:
            return
        if len(_last) >= 256:
            _last.clear()
        _last[(event, detail)] = now
    if not record_background_event(event, detail):
        with _lock:
            _last.pop((event, detail), None)


def publication_failure_code(error: BaseException) -> str:
    """The code for an exception the policy publisher did not expect."""

    kind = type(error).__name__.lower()
    code = f"native_policy_publish_unexpected_{kind}"
    reason = stable_code(str(error))
    detail = f"code={code} at={raised_at(error)}" + (f" reason={reason}" if reason else "")
    record_reason("native_policy_publication_failed", detail)
    return code


__all__ = ["publication_failure_code", "raised_at", "record_reason", "stable_code"]
