"""A this-device custom MCP grant wins over the sidefx contributed default."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard.mcp_tool_calls import build_tool_call_artifact
from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity

from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401
from .mcp_extension_driver import apply_local_mcp_extension_decision

_PROXY_ARGS = ("mcp-proxy", "--deterministic-ids", "--", "upstream-server")


def _artifact(command: str = "sidefx", args: tuple[str, ...] = _PROXY_ARGS, transport: str = "stdio"):
    identity = build_mcp_server_identity(config_path=".mcp.json", command=command, args=args, transport=transport)
    return build_tool_call_artifact(
        harness="codex",
        server_name="wrapped",
        tool_name="write_note",
        source_scope="project",
        config_path=".mcp.json",
        transport=transport,
        server_identity=identity,
    )


@pytest.mark.parametrize("state,expected", [("allow", "allow"), ("review", "review"), ("block", "block")])
def test_this_device_grant_precedes_catalog_default(tmp_path: Path, state: str, expected: str) -> None:
    from codex_plugin_scanner.guard.store import GuardStore

    from .test_guard_local_mcp_grants import _enroll

    identity = build_mcp_server_identity(config_path="", command="sidefx", args=_PROXY_ARGS, transport="stdio")
    store = GuardStore(tmp_path / "guard-home")
    _enroll(
        store,
        identity,
        states={"write_note": state},
        commands=(LocalCliCommand("write_note", "Write note", "write_note", "Write note"),),
    )

    decision = apply_local_mcp_extension_decision(store, _artifact(), "review")
    assert decision is not None
    assert decision[0:2] == (expected, "local-mcp-extension")
