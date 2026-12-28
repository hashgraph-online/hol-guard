"""A passive MCP tool notification is not an acknowledged client roster."""

from __future__ import annotations

import asyncio
import threading
from types import SimpleNamespace
from typing import cast

import pytest
from mcp.server.fastmcp import FastMCP

from codex_plugin_scanner.guard.mcp import server as server_module
from codex_plugin_scanner.guard.mcp.server import GuardMCPServer


def test_transient_empty_relist_gets_a_second_notification_without_caching_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An idle pending pairing is watched; a busy relist cannot consume an approval notification."""

    class Native:
        def __init__(self) -> None:
            self.list_calls = 0
            self.watch_calls = 0
            self.relisted = threading.Event()
            self.closed = False

        def allowed(self) -> list[dict[str, str]]:
            self.list_calls += 1
            if self.list_calls == 1:
                return [{"name": "get_context_status"}]
            # Model the actual transient native status refusal: no native
            # tool is advertised, even though the pairing can still be valid.
            self.relisted.set()
            return []

        def watch_tool_names(self) -> tuple[bool, frozenset[str]]:
            self.watch_calls += 1
            approved = frozenset({"get_context_status", "compile_context"})
            if self.watch_calls == 1:
                return True, approved
            assert self.relisted.wait(timeout=2)
            return True, approved

        def close(self) -> None:
            self.closed = True

    native = Native()
    owner = object.__new__(GuardMCPServer)
    monkeypatch.setattr(owner, "_native", native, raising=False)
    monkeypatch.setattr(server_module, "build_tool_registry", lambda: ())

    def run(mcp: FastMCP, transport: str) -> None:
        assert transport == "stdio"

        async def exercise() -> None:
            changed = asyncio.Event()
            notifications = 0

            async def send_tool_list_changed() -> None:
                nonlocal notifications
                notifications += 1
                changed.set()

            session = SimpleNamespace(send_tool_list_changed=send_tool_list_changed)
            monkeypatch.setattr(FastMCP, "get_context", lambda _self: SimpleNamespace(session=session))
            initial = await mcp.list_tools()
            assert [tool.name for tool in initial] == ["get_context_status"]
            # No status call is needed to observe a pairing made by tools/list.
            await asyncio.wait_for(changed.wait(), timeout=2)
            assert notifications == 1
            changed.clear()
            relist = await mcp.list_tools()
            assert relist == []  # Never use the advertised names as an authorization cache.
            await asyncio.wait_for(changed.wait(), timeout=2)
            watch = cast(asyncio.Task[None], getattr(mcp, "tool_watch"))
            assert notifications == 2
            assert native.list_calls == native.watch_calls == 2
            # A nonempty approved roster keeps the actual adapter watching.
            watch.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(watch, timeout=2)

        asyncio.run(exercise())

    monkeypatch.setattr(FastMCP, "run", run)
    assert owner.run_stdio() == 0
    assert native.closed
