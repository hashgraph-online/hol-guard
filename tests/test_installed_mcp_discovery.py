"""Installed native scanner discovery observes a synthetic capture exactly once."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from zipfile import ZipFile

import pytest
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.integrations.scanner_process_io import ScannerProcessResult
from codex_plugin_scanner.mcp_stdio_capabilities import MCP_PROTOCOL_VERSIONS
from codex_plugin_scanner.mcp_stdio_protocol import _mcp_probe_input, _McpDiscoveryPages

from codex_plugin_scanner import native_mcp_discovery_stdio as stdio
from codex_plugin_scanner.native_mcp_discovery_compat import project_observed_stdio
from codex_plugin_scanner.native_mcp_discovery_transport import FEATURE, PinnedDiscoveryTransport, select

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]


def _frame(ident: int, result: dict) -> bytes:
    return (json.dumps({"jsonrpc": "2.0", "id": ident, "result": result}, separators=(",", ":")) + "\n").encode()


@pytest.mark.parametrize("deep", [False, True])
def test_installed_scanner_mcp_discovery_current_or_prior(deep, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.test_installed_surface_read_retirement import _selected_identity

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as archive:
        assert Path(stdio.__file__).read_bytes() == archive.read("codex_plugin_scanner/native_mcp_discovery_stdio.py")
    status = native_runtime.native_runtime_status()
    assert status.capabilities is not None
    transport = select(deadline=time.monotonic() + 10)
    assert isinstance(transport, PinnedDiscoveryTransport)
    if kind == "current":
        assert FEATURE in status.capabilities.features and not transport.bundled
        assert transport.identity == status.identity
    else:
        # A pure scanner helper may use the verified bundled candidate, not
        # an unverified alternate runtime. The selected previous runtime
        # remains the actual protection runtime for the installed workflow.
        assert FEATURE not in status.capabilities.features and transport.bundled
        bundled = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
        assert bundled.manifest is not None and transport.identity == bundled.identity

    protocol = MCP_PROTOCOL_VERSIONS[0]
    shared = {"resultType": "complete", "ttlMs": 10, "cacheScope": "private"}
    first = _frame(1, {**shared, "supportedVersions": [protocol], "capabilities": {"tools": {}}})
    second = first
    for ident, field in ((2, "tools"), (3, "resources"), (4, "prompts")):
        second += _frame(ident, {**shared, field: []})
    if deep:
        second += (
            b'{"jsonrpc":"2.0","method":"notifications/progress","params":{"fixture":'
            + (b"[" * 160 + b"null" + b"]" * 160)
            + b"}}\n"
        )
    prior = _McpDiscoveryPages(protocol)
    first_write = prior.advance(first)
    second_write = prior.advance(second)
    result = ScannerProcessResult(0, second.decode(), "synthetic", False, second, b"synthetic")
    expected = project_observed_stdio(result, prior, protocol, "fixture", None, None)
    launches = []
    calls = []
    original = PinnedDiscoveryTransport.call

    def observe(self, raw, **kwargs):
        calls.append(json.loads(raw)["operation"])
        return original(self, raw, **kwargs)

    def process(command, **kwargs):
        launches.append(command)
        assert kwargs["deny_network"] is True
        assert kwargs["input_text"] == _mcp_probe_input(protocol)
        assert kwargs["stdin_exchange"](first) == first_write
        assert kwargs["stdin_exchange"](second) == second_write
        return result

    monkeypatch.setattr(stdio, "run_bounded_scanner_process", process)
    monkeypatch.setattr(PinnedDiscoveryTransport, "call", observe)
    actual = stdio.probe_selected(["synthetic-never-executed"], "fixture", None, None, transport)
    assert actual == expected
    assert len(launches) == 1
    assert calls == (["begin", "advance"] if deep else ["begin", "advance", "advance", "prepare", "finish"])
    assert _selected_identity(kind) == selected
