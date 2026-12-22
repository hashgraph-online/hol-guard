"""Wire requests the native release-gate benchmark sends to the Rust hook runtime.

Every request is synthetic: a fixed file read and two MCP tool calls with example names.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path


def _payload(sample: int | None = None) -> dict[str, object]:
    sample_marker = "" if sample is None else f"// benchmark sample {sample}\n"
    return {
        "hook_event_name": "PostToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": "src/example.ts"},
        "tool_response": [{"type": "text", "text": ("export const value = 1;\n" * 40) + sample_marker}],
    }


def _wire_request(
    *,
    workspace: Path,
    guard_home: Path,
    request_id: str = "native-benchmark-oneshot",
    sample: int | None = None,
    policy_snapshot: Mapping[str, object] | None = None,
) -> str:
    if policy_snapshot is None:
        request = {
            "protocol_version": 1,
            "request_id": request_id,
            "harness": "claude-code",
            "event_name": "PostToolUse",
            "payload": _payload(sample),
            "cwd": str(workspace),
            "home_dir": str(workspace),
            "guard_home": str(guard_home),
            "source_ref_external_allowed": False,
            "observe_mode": False,
            "deadline_budget_ms": 5_000,
        }
    else:
        generation = policy_snapshot.get("generation")
        request = {
            "schema": "guard-hook-envelope.v2",
            "request_id": request_id,
            "harness": "claude-code",
            "event": "PostToolUse",
            "raw_payload": _payload(sample),
            "deadline_budget_ms": 5_000,
            "policy_generation": generation,
            "policy_snapshot": {
                "generation": generation,
                "policy_digest": policy_snapshot.get("policy_digest"),
                "runtime_identity": policy_snapshot.get("runtime_identity"),
            },
            "source": {
                "cwd": str(workspace),
                "home_dir": str(workspace),
                "guard_home": str(guard_home),
                "source_ref_external_allowed": False,
            },
        }
    return json.dumps(request, separators=(",", ":"))


# A browser driver call and an ordinary MCP call of the same shape. Both use
# synthetic names; the browser call exercises driver matching, the session store
# and the browser overlays that an ordinary MCP call skips.
_BROWSER_TOOL = ("mcp__playwright__browser_navigate", {"url": "https://shop.example.test/"})
_PLAIN_MCP_TOOL = ("mcp__example-docs__search_docs", {"query": "release notes"})
_BENCH_SESSION = "native-benchmark-session"


def _pretool_wire_request(
    *,
    workspace: Path,
    guard_home: Path,
    request_id: str,
    tool: tuple[str, Mapping[str, object]],
    policy_snapshot: Mapping[str, object],
) -> str:
    tool_name, tool_input = tool
    generation = policy_snapshot.get("generation")
    request = {
        "schema": "guard-hook-envelope.v2",
        "request_id": request_id,
        "harness": "claude-code",
        "event": "PreToolUse",
        "raw_payload": {
            "session_id": _BENCH_SESSION,
            "hook_event_name": "PreToolUse",
            "tool_name": tool_name,
            "tool_input": dict(tool_input),
        },
        "deadline_budget_ms": 5_000,
        "policy_generation": generation,
        "policy_snapshot": {
            "generation": generation,
            "policy_digest": policy_snapshot.get("policy_digest"),
            "runtime_identity": policy_snapshot.get("runtime_identity"),
        },
        "source": {
            "cwd": str(workspace),
            "home_dir": str(workspace),
            "guard_home": str(guard_home),
            "source_ref_external_allowed": False,
        },
    }
    return json.dumps(request, separators=(",", ":"))
