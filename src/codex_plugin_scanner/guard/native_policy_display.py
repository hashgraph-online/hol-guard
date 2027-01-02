"""Request-bound read-only policy report projection through a verified native helper."""

from __future__ import annotations

import hashlib
import json
import time
from typing import cast

from .mdm.runtime_request import runtime_answer, runtime_offers

_FEATURE = "native-policy-passive-display-v1"
_SCHEMA = "guard.policy-passive-display.v1"
_MAX_WIRE = 6 * 1024 * 1024
_MAX_REPLY = 2 * 1024 * 1024


class NativePolicyDisplayError(ValueError):
    """The native report owner is unavailable or returned an unbound result."""


def display_available() -> bool:
    return runtime_offers(_FEATURE, status_timeout_seconds=20.0, allow_bundled_helper=True)


def project_display(operation: str, facts: dict[str, object]) -> dict[str, object]:
    try:
        wire = json.dumps(
            {"schema": _SCHEMA, "operation": operation, "facts": facts},
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )
        raw = wire.encode("utf-8")
        if len(raw) > _MAX_WIRE:
            raise NativePolicyDisplayError("native_policy_display_unavailable")
        reply = runtime_answer(
            _FEATURE,
            "policy-passive-display",
            wire,
            deadline=time.monotonic() + 25.0,
            status_timeout_seconds=20.0,
            output_limit=_MAX_REPLY,
            allow_bundled_helper=True,
            bounded_input=True,
            reject_duplicate_reply_keys=True,
        )
        if (
            not isinstance(reply, dict)
            or set(reply) != {"schema", "request_sha256", "operation", "result"}
            or reply["schema"] != _SCHEMA
            or reply["operation"] != operation
            or reply["request_sha256"] != hashlib.sha256(raw).hexdigest()
            or not isinstance(reply["result"], dict)
        ):
            raise NativePolicyDisplayError("native_policy_display_unavailable")
        return cast(dict[str, object], reply["result"])
    except (OSError, RuntimeError, ValueError, TypeError) as error:
        raise NativePolicyDisplayError("native_policy_display_unavailable") from error
