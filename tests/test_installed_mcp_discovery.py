"""Installed native scanner discovery observes a synthetic capture exactly once."""

from __future__ import annotations

import json
import os
import time
from dataclasses import asdict
from pathlib import Path
from zipfile import ZipFile

import pytest

from codex_plugin_scanner import native_mcp_discovery_stdio as stdio
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.integrations.scanner_process_io import ScannerProcessResult
from codex_plugin_scanner.native_mcp_discovery_transport import FEATURE, PinnedDiscoveryTransport, select
from codex_plugin_scanner.version import __version__

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]


@pytest.mark.parametrize("depth", [0, 160, 5000, 9000])
def test_installed_scanner_mcp_discovery_current_or_prior(depth, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.test_installed_surface_read_retirement import _selected_identity

    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as archive:
        assert Path(stdio.__file__).read_bytes() == archive.read("codex_plugin_scanner/native_mcp_discovery_stdio.py")
        shipped = set(archive.namelist())
        for retired in (
            "mcp_stdio_protocol.py",
            "mcp_stdio_summary.py",
            "native_mcp_discovery_compat.py",
            "mcp_discovery_frames.py",
        ):
            assert f"codex_plugin_scanner/{retired}" not in shipped

    status = native_runtime.native_runtime_status()
    assert status.capabilities is not None
    transport = select(deadline=time.monotonic() + 10)
    assert isinstance(transport, PinnedDiscoveryTransport)
    if kind == "current" or FEATURE in status.capabilities.features:
        assert FEATURE in status.capabilities.features and not transport.bundled
        assert transport.identity == status.identity
    else:
        # A pure scanner helper may use the verified bundled candidate, not
        # an unverified alternate runtime. The selected previous runtime
        # remains the actual protection runtime for the installed workflow.
        assert FEATURE not in status.capabilities.features and transport.bundled
        bundled = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
        assert bundled.manifest is not None and transport.identity == bundled.identity

    oracle = json.loads((Path(__file__).parent / "fixtures" / "mcp_discovery_installed_deep.json").read_text())
    row = next(item for item in oracle if item["depth"] == depth)
    first = bytes.fromhex(row["first"])
    second = bytes.fromhex(row.get("second", row.get("second_base", "")))
    if depth:
        second += (
            b'{"jsonrpc":"2.0","method":"notifications/progress","params":{"fixture":'
            + b"[" * depth
            + b"null"
            + b"]" * depth
            + b"}}\n"
        )
    version = __version__.encode()

    def current_version(value: bytes) -> bytes:
        return value.replace(b'"version":"3.63.0"', b'"version":"' + version + b'"')

    first_write, second_write = [(current_version(bytes.fromhex(write)), done) for write, done in row["writes"]]
    result = ScannerProcessResult(0, second.decode(), "synthetic", False, second, b"synthetic")
    launches = []
    calls = []
    original = PinnedDiscoveryTransport.call

    def observe(self, raw, **kwargs):
        calls.append(json.loads(raw)["operation"])
        return original(self, raw, **kwargs)

    def process(command, **kwargs):
        launches.append(command)
        assert kwargs["deny_network"] is True
        assert kwargs["input_text"].encode() == current_version(row["initial"].encode())
        assert kwargs["stdin_exchange"](first) == first_write
        assert kwargs["stdin_exchange"](second) == second_write
        return result

    monkeypatch.setattr(stdio, "run_bounded_scanner_process", process)
    monkeypatch.setattr(PinnedDiscoveryTransport, "call", observe)
    actual = stdio.probe_selected(["synthetic-never-executed"], "fixture", None, None, transport)
    cases, trace = actual
    assert trace is not None
    actual_json = json.loads(json.dumps({"cases": [asdict(case) for case in cases], "trace": asdict(trace)}))
    assert actual_json == {"cases": row["cases"], "trace": row["trace"]}
    assert len(launches) == 1
    assert calls == ["begin", "advance", "advance", "prepare", "finish"]
    assert _selected_identity(kind) == selected
