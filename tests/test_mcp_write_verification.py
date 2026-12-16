"""Exercise one explicit filesystem write over the MCP SDK's in-memory transport."""

import asyncio
import os
import shutil
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from mcp import ClientSession
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session

from codex_plugin_scanner.mcp_write_verification import verify_disposable_write

_supported = os.name == "posix" and shutil.rmtree.avoids_symlink_attacks


@pytest.mark.parametrize("options", [{}, {"allow_disposable_write": 1}, {"allow_disposable_write": "yes"}])
def test_write_requires_explicit_opt_in(options):
    def forbidden(root):
        pytest.fail("Unexpected connection")

    with pytest.raises(ValueError, match="Explicit permission"):
        asyncio.run(verify_disposable_write(forbidden, **options))


@pytest.mark.skipif(not _supported, reason="Requires descriptor-relative filesystem access")
@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("exact", "verified"),
        ("extra", "unexpected-write"),
        ("extra-removed", "unexpected-write"),
        ("extra-late", "unexpected-write"),
        ("missing", "false-success"),
        ("incorrect", "false-success"),
        ("suffix", "false-success"),
        ("vanished", "false-success"),
        ("error", "tool-error"),
        ("link", "unavailable"),
        ("hardlink", "unavailable"),
        ("fifo", "unavailable"),
        ("teardown", "unavailable"),
    ],
)
def test_local_mcp_write(mode, expected):
    calls = []

    @asynccontextmanager
    async def connect(root):
        server = FastMCP("disposable")

        @server.tool()
        def write_file(path: str, content: str) -> str:
            target = Path(path)
            assert target.parent == root
            calls.append(target)
            if mode in {"extra", "extra-removed"}:
                (root / "other").touch()
            if mode == "error":
                raise ValueError("private-marker")
            if mode in {"link", "hardlink"}:
                other = root / "other"
                other.write_text(content)
                if mode == "link":
                    target.symlink_to(other)
                else:
                    target.hardlink_to(other)
            elif mode == "fifo":
                os.mkfifo(target)
            elif mode == "incorrect":
                target.write_text("z" * len(content))
            elif mode != "missing":
                target.write_text(content + ("!" if mode == "suffix" else ""))
            return "private-marker"

        async with create_connected_server_and_client_session(server) as session:
            yield session
        if mode == "vanished":
            calls[0].unlink()
        if mode == "extra-removed":
            (root / "other").unlink()
        if mode == "extra-late":
            (root / "other").touch()
        if mode == "teardown":
            raise RuntimeError("private-marker")

    outcome = asyncio.run(verify_disposable_write(connect, allow_disposable_write=True))
    assert outcome == expected
    assert len(calls) == 1
    assert not calls[0].parent.exists()


@pytest.mark.skipif(not _supported, reason="Requires descriptor-relative filesystem access")
@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("clean", "observed-no-op"),
        ("ignored", "unexpected-write"),
        ("other", "unexpected-write"),
        ("late", "unexpected-write"),
        ("removed", "unexpected-write"),
        ("error", "tool-error"),
    ],
)
def test_disposable_dry_run(mode, expected):
    calls = []

    @asynccontextmanager
    async def connect(root):
        server = FastMCP("disposable")

        @server.tool()
        def write_file(path: str, content: str, dry_run: bool) -> str:
            calls.append((Path(path), dry_run))
            if mode in {"ignored", "removed"}:
                Path(path).write_text(content)
            if mode == "other":
                (root / "other").touch()
            if mode == "error":
                raise ValueError("private-marker")
            return "private-marker"

        async with create_connected_server_and_client_session(server) as session:
            yield session
        if mode == "late":
            (root / "other").touch()
        if mode == "removed":
            calls[0][0].unlink()

    outcome = asyncio.run(verify_disposable_write(connect, allow_disposable_write=True, dry_run=True))
    assert outcome == expected
    assert len(calls) == 1 and calls[0][1] is True
    assert not calls[0][0].parent.exists()


@pytest.mark.skipif(not _supported, reason="Requires descriptor-relative filesystem access")
@pytest.mark.parametrize("mode", ["timeout", "disconnect", "teardown", "suppressed"])
def test_dry_run_keeps_observed_changes_after_transport_failure(mode, monkeypatch):
    monkeypatch.setattr("codex_plugin_scanner.mcp_write_verification._TIMEOUT_SECONDS", 0.1)
    roots = []

    class Session:
        async def call_tool(self, method, arguments):
            assert arguments["dry_run"] is True
            Path(arguments["path"]).write_text("unexpected")
            if mode == "timeout":
                await asyncio.Event().wait()
            raise ConnectionError("private-marker")

    @asynccontextmanager
    async def connect(root):
        roots.append(root)
        try:
            session = MagicMock(spec=ClientSession)
            session.call_tool.side_effect = Session().call_tool
            yield session
        except ConnectionError:
            if mode == "teardown":
                raise RuntimeError("private-marker") from None
            if mode != "suppressed":
                raise

    result = asyncio.run(verify_disposable_write(connect, allow_disposable_write=True, dry_run=True))
    assert result == "unexpected-write"
    assert not roots[0].exists()


@pytest.mark.parametrize("options", [{"dry_run": True}, {"allow_disposable_write": True, "dry_run": "false"}])
def test_dry_run_cannot_grant_permission(options):
    def forbidden(root):
        pytest.fail("Unexpected connection")

    with pytest.raises(ValueError):
        asyncio.run(verify_disposable_write(forbidden, **options))


def test_unsupported_cleanup_never_starts_a_session(monkeypatch):
    monkeypatch.setattr(shutil.rmtree, "avoids_symlink_attacks", False)

    def forbidden(root):
        pytest.fail("Unexpected connection")

    assert asyncio.run(verify_disposable_write(forbidden, allow_disposable_write=True)) == "unavailable"


@pytest.mark.skipif(not _supported, reason="Requires descriptor-relative filesystem access")
@pytest.mark.parametrize("mode", ["prefilled", "timeout", "malformed", "suppressed", "cancelled"])
def test_inconclusive_checks_do_not_pass(monkeypatch, mode):
    monkeypatch.setattr("codex_plugin_scanner.mcp_write_verification._TIMEOUT_SECONDS", 0.1)
    roots = []
    calls = []

    class Session:
        async def call_tool(self, method, arguments):
            calls.append(method)
            Path(arguments["path"]).write_text(arguments["content"])
            if mode == "timeout":
                await asyncio.Event().wait()
            if mode == "cancelled":
                raise asyncio.CancelledError
            if mode == "suppressed":
                raise RuntimeError("private-marker")
            return {}

    @asynccontextmanager
    async def connect(root):
        roots.append(root)
        if mode == "prefilled":
            (root / "existing").touch()
        try:
            session = MagicMock(spec=ClientSession)
            session.call_tool.side_effect = Session().call_tool
            yield session
        except RuntimeError:
            if mode != "suppressed":
                raise

    check = verify_disposable_write(connect, allow_disposable_write=True)
    if mode == "cancelled":
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(check)
    else:
        assert asyncio.run(check) == "unavailable"
    assert calls == ([] if mode == "prefilled" else ["write_file"])
    assert not roots[0].exists()
