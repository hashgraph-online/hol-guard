"""Probe negotiated sessions in a real, contained stdio subprocess."""

import os
import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server


@pytest.mark.skipif(os.name == "nt", reason="requires network containment")
@pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18"])
def test_earlier_session_discovery(tmp_path: Path, version: str) -> None:
    server = tmp_path / "session.py"
    server.write_text(
        """
import json
import sys

initialized = False
for line in sys.stdin:
    request = json.loads(line)
    method = request["method"]
    if method == "server/discover":
        break
    if method == "initialize":
        result = {"protocolVersion": sys.argv[1], "serverInfo": {"name": "demo", "version": "1"},
                  "capabilities": {"tools": {}, "tasks": {"list": {}}}}
    elif method == "notifications/initialized":
        if sys.argv[1] == "2025-03-26":
            notice = {"jsonrpc": "2.0", "method": "notifications/message",
                      "params": {"level": "info", "data": "private message"}}
            print(json.dumps([notice, notice]), flush=True)
        initialized = True
        continue
    elif initialized and method in ("tools/list", "prompts/list", "resources/list"):
        result = {method.split("/")[0]: []}
    else:
        raise SystemExit(1)
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
""",
        encoding="utf-8",
    )
    cases, trace = probe_mcp_stdio_server(tmp_path, "demo", {"command": sys.executable, "args": [str(server), version]})
    assert all(case.passed for case in cases)
    assert trace and trace.protocol_version == version
    assert "private message" not in trace.stdout
    assert "tools" in trace.capabilities and "tasks" not in trace.capabilities
