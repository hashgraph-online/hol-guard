"""Resident bridge for approval-bound secret delivery.

The bridge is kept separate from the larger execution transport module so the
secret route has a small, auditable surface. It sends the complete native
approval request and accepts only the metadata-only result contract.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from codex_plugin_scanner.guard.native_execution import _resident_request

_SECRET_EXECUTION_FEATURE = "secret-exec-v1"
_SECRET_EXECUTION_RESULT_SCHEMA = "guard.secret-exec-result.v1"


def secret_execute_native(
    request: Mapping[str, object],
    *,
    guard_home: Path,
    timeout_seconds: float = 35.0,
) -> dict[str, object] | None:
    """Run one approval-bound secret delivery through the resident.

    Callers cannot construct an execution binding locally. A missing feature,
    malformed response, or unavailable resident returns ``None`` so callers
    fail closed.
    """

    return _resident_request(
        operation="secret_execute",
        request=dict(request),
        guard_home=guard_home,
        timeout_seconds=timeout_seconds,
        required_feature=_SECRET_EXECUTION_FEATURE,
        response_schema=_SECRET_EXECUTION_RESULT_SCHEMA,
    )
