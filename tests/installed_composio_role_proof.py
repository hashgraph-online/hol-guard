"""Installed-wheel assertions for the Rust-owned Composio routing contract."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from uuid import uuid4

from codex_plugin_scanner.guard.native_resident_decision import BoundCall, bound_resident_call
from codex_plugin_scanner.guard.native_runtime import NativeRuntimeStatus

_FEATURE = "composio-role-v1"
_CALL = BoundCall(
    operation="composio_role",
    feature=_FEATURE,
    prefix="installed_composio_role",
    result_schema="guard-composio-role-result.v1",
    max_request_bytes=16 * 1024,
    timeout_seconds=2.0,
    check_circuit=True,
    transport_failure="unavailable",
)
_RETIRED = (
    "codex_plugin_scanner.guard.native_composio_role",
    "codex_plugin_scanner.guard.runtime.composio_contract",
)


def assert_retired_composio_absent(members: set[str]) -> None:
    for name in _RETIRED:
        assert name.replace(".", "/") + ".py" not in members
        assert importlib.util.find_spec(name) is None


def assert_installed_composio_role(status: NativeRuntimeStatus, guard_home: Path) -> None:
    """Ask the already verified resident for roles without executing a tool."""
    assert status.identity and status.capabilities
    # Both the current and the pinned previous stable builds advertise this owner.
    assert _FEATURE in status.capabilities.features
    for suffix, expected_role, expected_review in (
        ("search_tools", "discovery", False),
        ("multi_execute_tool", "batch", True),
        ("brand_new", "unknown", True),
    ):
        reply = bound_resident_call(
            _CALL,
            {
                "schema": "guard-composio-role-request.v1",
                "request_id": f"installed-composio-role-{uuid4().hex}",
                "tool_name": f"mcp__codex_apps__composio__composio_{suffix}",
            },
            guard_home=guard_home,
            status=status,
        )
        assert reply.envelope.get("status") == reply.envelope.get("code") == "ok"
        assert reply.envelope.get("role") == expected_role
        assert reply.envelope.get("requires_action_review") is expected_review
        reply.healthy()
