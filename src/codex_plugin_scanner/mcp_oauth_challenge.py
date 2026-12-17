"""Extract one unambiguous Bearer metadata URL without retaining challenge text."""

import re
from collections.abc import Iterator

from .mcp_oauth_fields import advertised_scope_count

# RFC 9110 section 5.6.2. Values outside this alphabet require a quoted string.
_HTTP_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def _fields(value: str) -> Iterator[str]:
    start = 0
    quoted = escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted and char == ",":
            yield value[start:index].strip()
            start = index + 1
    if quoted:
        raise ValueError("Incomplete authentication challenge")
    yield value[start:].strip()


def _parameter_value(value: str) -> str:
    value = value.strip()
    if value.startswith('"'):
        result: list[str] = []
        escaped = False
        for index, char in enumerate(value[1:], 1):
            if escaped:
                result.append(char)
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                if index != len(value) - 1:
                    raise ValueError("Trailing authentication parameter content")
                return "".join(result)
            else:
                result.append(char)
        raise ValueError("Incomplete authentication parameter")
    if not _HTTP_TOKEN.fullmatch(value):
        raise ValueError("Invalid authentication parameter")
    return value


def bearer_parameters(headers: tuple[tuple[str, str], ...]) -> tuple[str | None, frozenset[str] | None]:
    selected: dict[str, str] = {}
    challenge = 0
    selected_challenge = None
    # Repeated field lines continue the same comma-separated challenge list.
    bearer = False
    for name, value in headers:
        if name.lower() != "www-authenticate":
            continue
        for field in _fields(value):
            if not field:
                continue
            key, separator, raw = field.partition("=")
            parts = key.split()
            if not separator or len(parts) > 1:
                if bearer and not separator and key.lower() in {"resource_metadata", "scope"}:
                    raise ValueError("Missing Bearer parameter value")
                challenge += 1
                bearer = bool(parts) and parts[0].lower() == "bearer"
                parts = parts[1:]
            if not bearer or not parts or parts[0].lower() not in {"resource_metadata", "scope"}:
                continue
            parameter = parts[0].lower()
            if selected_challenge is not None and selected_challenge != challenge:
                raise ValueError("Conflicting Bearer challenges")
            selected_challenge = challenge
            if parameter in selected or not separator or len(parts) != 1:
                raise ValueError("Ambiguous Bearer parameter")
            selected[parameter] = _parameter_value(raw)
            if not selected[parameter]:
                raise ValueError("Empty Bearer parameter")
    scopes = None
    if "scope" in selected:
        tokens = selected["scope"].split(" ")
        _ = advertised_scope_count({"scopes_supported": tokens})
        scopes = frozenset(tokens)
    return selected.get("resource_metadata"), scopes
