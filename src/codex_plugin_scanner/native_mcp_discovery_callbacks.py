"""Trusted local analyzer callbacks for a passive native discovery projection.

This module accepts only exact callback evidence already bound by the native
transport. It never performs a resource read, executes a command or fetches a
schema. Validation is from the existing offline bundled validators.
"""

import base64
import json

from codex_plugin_scanner.guard.strict_json_pairs import unique_json_object
from codex_plugin_scanner.mcp_discovery_frames import _finite_number
from codex_plugin_scanner.mcp_skill_integrity import _same_metadata
from codex_plugin_scanner.mcp_tool_schema import SchemaAnalyzerUnavailableError, valid_tool_schemas
from codex_plugin_scanner.skill_frontmatter import parse_skill_metadata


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
