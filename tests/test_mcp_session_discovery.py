"""Probe negotiated sessions in a real, contained stdio subprocess."""

import os
import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.skipif(os.name == "nt", reason="requires network containment")
@pytest.mark.parametrize(("version", "malformed"), [("2025-03-26", False), ("2025-03-26", True), ("2025-06-18", False)])
def test_earlier_session_discovery(tmp_path: Path, version: str, malformed: bool) -> None:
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
    reply = {"jsonrpc": "2.0", "id": request["id"], "result": result}
    if method == "tools/list" and sys.argv[1] == "2025-03-26":
        if sys.argv[2] == "bad":
            notice["params"] = "private message"
        reply = [notice, reply]
    print(json.dumps(reply), flush=True)
""",
        encoding="utf-8",
    )
    config = {"command": sys.executable, "args": [str(server), version, "bad" if malformed else "ok"]}
    cases, trace = probe_mcp_stdio_server(tmp_path, "demo", config)
    if malformed:
        assert any(not case.passed for case in cases)
        assert "private message" not in repr((cases, trace))
        return
    assert all(case.passed for case in cases)
    assert trace and trace.protocol_version == version
    assert "private message" not in trace.stdout
    assert "tools" in trace.capabilities and "tasks" not in trace.capabilities


def _session_frame(value, content_length):
    import json

    body = json.dumps(value).encode()
    if content_length:
        return b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
    return body + b"\n"


def _march_initialize():
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "protocolVersion": "2025-03-26",
            "serverInfo": {"name": "demo", "version": "1"},
            "capabilities": {"tools": {}},
        },
    }
