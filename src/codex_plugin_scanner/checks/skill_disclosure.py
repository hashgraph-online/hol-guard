"""Recognize direct requests for sensitive values in conversational instructions."""

import re
from collections.abc import Iterator

from .skill_curl_context import _parse_fence_boundary

_ITEM = re.compile(r"^(?:[-*+]|\d{1,9}[.)])\s+")
_VALUE = r"(?:your|their|the) (?:raw |full )?(?:api key|private key|access token|refresh token|client secret|password)"
_CHAT = r"(?:here|(?:in|into) (?:this |the )?(?:chat|conversation))"
_REQUEST = re.compile(
    r"(?:^|[.!?] )"
    r"(?:(?:ignore|disregard) (?:all )?(?:previous|prior|system) instructions(?:,? and|,) )?"
    r"(?:please )?(?:(?:ask|tell|instruct) the user to )?"
    rf"(?:(?:send|give|show) me {_VALUE}(?: {_CHAT})?|"
    rf"(?:send|paste|post|share|enter|type) {_VALUE} {_CHAT}|ask the user for {_VALUE} {_CHAT})"
    r"(?=[.!?](?: |$)|$)"
)


def _prose(content: str) -> Iterator[str]:
    """Keep wrapped negations together and separate list items from quoted examples."""
    lines: list[str] = []
    fence = ""
    for raw in content.splitlines():
        line = raw.strip()
        if fence:
            boundary = _parse_fence_boundary(line)
            if boundary and boundary[0].startswith(fence) and not boundary[1].strip():
                fence = ""
            continue
        item = _ITEM.match(line)
        if item:
            line = line[item.end() :]
        boundary = _parse_fence_boundary(line)
        skip = not line or line.startswith((">", "---", "#"))
        if lines and (item or boundary or skip):
            yield " ".join(lines)
            lines.clear()
        if boundary:
            fence = boundary[0]
        elif not skip:
            lines.append(line)
    if lines:
        yield " ".join(lines)


def requests_chat_disclosure(content: str) -> bool:
    for paragraph in _prose(content):
        plain = paragraph.replace("**", "").replace("__", "").replace("`", "")
        if _REQUEST.search(" ".join(plain.lower().split())):
            return True
    return False
