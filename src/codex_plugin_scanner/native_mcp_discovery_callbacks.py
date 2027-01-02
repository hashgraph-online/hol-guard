"""Trusted local analyzer callbacks for a passive native discovery projection.

This module accepts only exact callback evidence already bound by the native
transport. It never performs a resource read, executes a command or fetches a
schema. Validation is from the existing offline bundled validators.
"""

import base64
import json
import math
from decimal import Decimal, InvalidOperation

from codex_plugin_scanner.guard.strict_json_pairs import unique_json_object
from codex_plugin_scanner.mcp_skill_integrity import _same_metadata
from codex_plugin_scanner.mcp_tool_schema import SchemaAnalyzerUnavailableError, valid_tool_schemas
from codex_plugin_scanner.skill_frontmatter import parse_skill_metadata


class _RoundedFraction(float):
    """Preserve a JSON number that would change on a float round trip."""

    def __new__(cls, exact: Decimal) -> "_RoundedFraction":
        return super().__new__(cls, float(exact))

    def __init__(self, exact: Decimal) -> None:
        self.exact: Decimal = exact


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


def decode(text):
    return json.loads(
        text, object_pairs_hook=unique_json_object, parse_float=_finite_number, parse_constant=_finite_number
    )


def analyzer_verdict(tools_json):
    if tools_json is None:
        return None
    if not isinstance(tools_json, str) or len(tools_json) > 2 * 1024 * 1024:
        raise ValueError("Invalid callback evidence")
    tools = decode(tools_json)
    if not isinstance(tools, list) or not all(isinstance(tool, dict) for tool in tools):
        raise ValueError("Invalid selected tool list")
    try:
        return "valid" if valid_tool_schemas(tools) else "invalid"
    except SchemaAnalyzerUnavailableError:
        return "unavailable"


def primary_verdict(primary):
    if primary is None:
        return None
    if not isinstance(primary, dict) or set(primary) != {"bytes_base64", "expected_json"}:
        raise ValueError("Invalid primary evidence")
    try:
        raw = base64.b64decode(primary["bytes_base64"], validate=True)
        if len(raw) > 65536:
            return False
        parsed = parse_skill_metadata(raw.decode("utf-8"), verify=True)
        expected = decode(primary["expected_json"])
        return _same_metadata(parsed, expected)
    except (TypeError, ValueError, RecursionError):
        return False


def valid_digest(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def proof(body):
    if set(body) != {"operation", "evidence_sha256", "tools_json", "primary"} or body["operation"] != "prepare":
        raise ValueError("Invalid evidence")
    digest = body["evidence_sha256"]
    if not valid_digest(digest):
        raise ValueError("Invalid evidence digest")
    return {
        "evidence_sha256": digest,
        "analyzer": analyzer_verdict(body["tools_json"]),
        "primary_matches": primary_verdict(body["primary"]),
    }
