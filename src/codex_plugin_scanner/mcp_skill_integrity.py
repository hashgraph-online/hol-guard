"""Check content explicitly requested from an MCP skill's originating server."""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass

from .skill_frontmatter import parse_skill_metadata


def _same_metadata(actual: object, expected: object) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(actual, dict) and isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _same_metadata(actual[key], value) for key, value in expected.items()
        )
    if isinstance(actual, list) and isinstance(expected, list):
        return len(actual) == len(expected) and all(_same_metadata(a, b) for a, b in zip(actual, expected, strict=True))
    return actual == expected


@dataclass(frozen=True, slots=True)
class SkillFile:
    uri: str
    digest: str
    size: int

    def matches(self, response: dict[str, object], *, frontmatter: dict[str, object] | None) -> bool:
        result = response.get("result")
        if "error" in response or not isinstance(result, dict) or result.get("resultType") != "complete":
            return False
        contents = result.get("contents")
        if not isinstance(contents, list) or len(contents) != 1 or not isinstance(contents[0], dict):
            return False
        item = contents[0]
        if item.get("uri") != self.uri or ("text" in item) == ("blob" in item):
            return False
        text, blob = item.get("text"), item.get("blob")
        try:
            if isinstance(text, str):
                data = text.encode("utf-8")
            elif isinstance(blob, str):
                data = base64.b64decode(blob, validate=True)
            else:
                return False
            if len(data) != self.size or f"sha256:{hashlib.sha256(data).hexdigest()}" != self.digest.lower():
                return False
            if frontmatter is None:
                return True
            parsed = parse_skill_metadata(data.decode("utf-8"))
            return _same_metadata(parsed, frontmatter)
        except (binascii.Error, RecursionError, TypeError, ValueError):
            return False
