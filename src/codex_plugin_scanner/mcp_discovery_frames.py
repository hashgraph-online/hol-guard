"""Strict bounded framing for MCP discovery."""

import json
import math
import re
from decimal import Decimal, InvalidOperation

from .guard.strict_json_pairs import unique_json_object
from .mcp_stdio_capabilities import _DISCOVERY_FIELDS, _RoundedFraction, _valid_legacy_mcp_initialization


def _is_notification(message: dict[str, object]) -> bool:
    method = message.get("method")
    return (
        isinstance(method, str)
        and bool(method.strip())
        and not {"id", "result", "error"}.intersection(message)
        and isinstance(message.get("params", {}), dict)
    )


_MAX_PING_ID_LENGTH = 128


def _valid_legacy_ping_id(identifier: object) -> bool:
    return (type(identifier) is int and abs(identifier) < 2**53) or (
        isinstance(identifier, str) and len(identifier) <= _MAX_PING_ID_LENGTH
    )


def _valid_batch_member(message: dict[str, object], *, session: bool) -> bool:
    if "method" in message:
        if _is_notification(message):
            return True
        # The existing stdio session loop can answer a bounded ping. The
        # selected HTTP exchange still declines interactive server requests.
        return (
            session
            and message["method"] == "ping"
            and _valid_legacy_ping_id(message.get("id"))
            and not {"result", "error"}.intersection(message)
            and isinstance(message.get("params", {}), dict)
        )
    if type(message.get("id")) is not int or "params" in message:
        return False
    if "error" not in message:
        return isinstance(message.get("result"), dict)
    error = message["error"]
    return (
        "result" not in message
        and isinstance(error, dict)
        and type(error.get("code")) is int
        and isinstance(error.get("message"), str)
    )


class _DiscoveryValueError(ValueError):
    """A complete value violates the discovery contract."""


def _finite_number(literal: str) -> float:
    value = float(literal)
    if not math.isfinite(value):
        raise ValueError("MCP stdio output contains a non-finite number")
    # Preserve values which would change on a JSON round trip, including
    # fractional durations that round to whole numbers.
    try:
        exact = Decimal(literal)
    except InvalidOperation as exc:
        raise ValueError("MCP stdio number exceeds decimal limits") from exc
    if exact != Decimal(repr(value)):
        return _RoundedFraction(exact)
    return value


def _parse_mcp_messages(
    stdout: str | bytes, *, session: bool = False, march_response: bool = False
) -> list[dict[str, object]]:
    """Parse MCP stdio while honoring Content-Length in bytes, not characters."""

    raw = stdout.encode("utf-8") if isinstance(stdout, str) else stdout
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("MCP stdio output is not valid UTF-8") from exc
    messages: list[dict[str, object]] = []
    decoder = json.JSONDecoder(
        object_pairs_hook=unique_json_object, parse_constant=_finite_number, parse_float=_finite_number
    )
    cursor = 0
    batch_allowed = march_response
    max_frames = (len(_DISCOVERY_FIELDS) + 3) * 8
    parse_budget = max(1, len(raw) * 2)
    while cursor < len(raw):
        parse_budget -= 1
        if parse_budget < 0:
            raise ValueError("MCP stdio output exceeded the parser work budget")
        while cursor < len(raw) and raw[cursor] in b" \t\r\n":
            cursor += 1
        if cursor >= len(raw):
            break
        crlf_end = raw.find(b"\r\n\r\n", cursor)
        lf_end = raw.find(b"\n\n", cursor)
        if crlf_end < 0 or (0 <= lf_end < crlf_end):
            header_separator = b"\n\n"
            header_end = lf_end
        else:
            header_separator = b"\r\n\r\n"
            header_end = crlf_end
        if header_end >= 0 and raw[cursor : cursor + 15].lower().startswith(b"content-length:"):
            try:
                header = raw[cursor:header_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("MCP stdio Content-Length header is not ASCII") from exc
            length_match = re.search(r"(?im)^content-length:\s*(\d+)\s*$", header)
            cursor = header_end + len(header_separator)
            if length_match is None:
                raise ValueError("MCP stdio Content-Length header is invalid")
            length = int(length_match.group(1))
            candidate_bytes = raw[cursor : cursor + length]
            if len(candidate_bytes) != length:
                raise ValueError("MCP stdio Content-Length frame is truncated")
            try:
                candidate = candidate_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("MCP stdio Content-Length frame is not valid UTF-8") from exc
            cursor += length
            try:
                value = decoder.decode(candidate)
            except json.JSONDecodeError:
                raise ValueError("MCP stdio Content-Length frame is not valid JSON") from None
            except ValueError as exc:
                raise _DiscoveryValueError("Invalid MCP stdio JSON field or number") from exc
        else:
            try:
                suffix = raw[cursor:].decode("utf-8")
                leading = len(suffix) - len(suffix.lstrip())
                value, next_cursor = decoder.raw_decode(suffix.lstrip())
            except json.JSONDecodeError:
                raise ValueError("MCP stdio output contains a non-JSON message") from None
            except ValueError as exc:
                raise _DiscoveryValueError("Invalid MCP stdio JSON field or number") from exc
            consumed_text = suffix[: leading + next_cursor]
            cursor += len(consumed_text.encode("utf-8"))
        if march_response and messages:
            raise _DiscoveryValueError("Expected one HTTP response body")
        if isinstance(value, list):
            if not batch_allowed or not value:
                raise _DiscoveryValueError("Unexpected MCP batch")
            items = value
        else:
            items = [value]
        if len(messages) + len(items) > max_frames:
            raise _DiscoveryValueError("MCP stdio output exceeded the message budget")
        for item in items:
            if not isinstance(item, dict) or item.get("jsonrpc") != "2.0":
                raise _DiscoveryValueError("MCP stdio output contains an invalid JSON-RPC message")
            if isinstance(value, list) and not _valid_batch_member(item, session=session):
                raise _DiscoveryValueError("Invalid MCP discovery batch member")
            if session and "method" not in item and item.get("id") == 1:
                result = item.get("result")
                batch_allowed = (
                    type(item["id"]) is int
                    and "error" not in item
                    and isinstance(result, dict)
                    and result.get("protocolVersion") == "2025-03-26"
                    and _valid_legacy_mcp_initialization(result)
                )
            messages.append(item)
    return messages
