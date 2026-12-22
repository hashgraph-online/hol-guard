"""Sandbox defaults and declarations used by the scanner's approval check."""

import re

RISKY_APPROVAL_PATTERNS = (
    re.compile(r"danger-full-access"),
    re.compile(r'approval[_ -]?policy["\']?\s*[:=]\s*["\']never["\']', re.I),
    re.compile(r'approvalMode["\']?\s*[:=]\s*["\']bypass["\']', re.I),
)

_MODE = r"(?:read-only|workspace-write|danger-full-access)"
_QUOTED_MODE = rf"(?:\"{_MODE}\"|'{_MODE}')"
_SANDBOX_MODE_TYPE_ALIAS = re.compile(
    rf"[ \t]*(?:export[ \t]+)?type[ \t]+[A-Za-z_$][A-Za-z0-9_$]*[ \t]*=[ \t]*"
    rf"{_QUOTED_MODE}(?:[ \t]*\|[ \t]*{_QUOTED_MODE}){{1,2}}[ \t]*;?[ \t]*"
)


def is_sandbox_mode_type_alias(line: str) -> bool:
    """Recognize a line containing only a union of supported sandbox-mode literals."""
    return _SANDBOX_MODE_TYPE_ALIAS.fullmatch(line.removesuffix("\r")) is not None
