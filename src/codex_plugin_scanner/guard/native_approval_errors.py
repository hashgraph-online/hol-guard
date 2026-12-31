"""Finite native approval and resident error vocabulary.

The resident can return only these bounded codes to the Python orchestration
layer.  Error text, paths, and arbitrary native diagnostics never cross this
boundary.
"""

from __future__ import annotations

from .native_command_control_errors import NATIVE_COMMAND_CONTROL_ERROR_CODES
from .native_refusal_catalog import HOST_REFUSAL_CATALOG

NATIVE_APPROVAL_ERROR_CODES = HOST_REFUSAL_CATALOG.approval
NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES = HOST_REFUSAL_CATALOG.lifecycle
GENERIC_FAILURE_CODES = HOST_REFUSAL_CATALOG.generic


FINITE_FAILURE_CODES = (
    NATIVE_APPROVAL_ERROR_CODES
    | NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES
    | NATIVE_COMMAND_CONTROL_ERROR_CODES
    | GENERIC_FAILURE_CODES
)


def resident_refusal_code(payload: object) -> str | None:
    """Return the code of an exact ``{"error", "retryable"}`` resident refusal frame.

    Anything else, including codes outside the finite vocabulary, is not a
    refusal and returns ``None``.
    """
    if not isinstance(payload, dict) or set(payload) != {"error", "retryable"}:
        return None
    code = payload["error"]
    if type(payload["retryable"]) is not bool or not isinstance(code, str):
        return None
    return code if code in FINITE_FAILURE_CODES else None


__all__ = [
    "FINITE_FAILURE_CODES",
    "GENERIC_FAILURE_CODES",
    "NATIVE_APPROVAL_ERROR_CODES",
    "NATIVE_COMMAND_CONTROL_ERROR_CODES",
    "NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES",
    "resident_refusal_code",
]
