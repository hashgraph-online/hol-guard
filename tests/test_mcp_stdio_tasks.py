"""Bounded legacy task listing and read-only modern extension discovery."""

import json
import os
import sys
from unittest.mock import patch

import pytest
from codex_plugin_scanner import mcp_stdio_verification as verification
from codex_plugin_scanner.mcp_stdio_capabilities import valid_task
from codex_plugin_scanner.mcp_stdio_verification import probe_mcp_stdio_server

SERVER = """
import json, sys
mode = sys.argv[3]
modern = sys.argv[1] == "modern"
advertised = sys.argv[2] == "yes"
caps = {"tools": {}, "resources": {}, "prompts": {}}
if modern:
    caps["extensions"] = {"io.modelcontextprotocol/tasks": {}, "private-extension": {}} if advertised else {}
    if mode == "mixed":
        caps["tasks"] = {"list": {}}
elif advertised:
    if mode == "tasks-only":
        caps.clear()
    caps["tasks"] = {"list": {}}
for line in sys.stdin:
    request = json.loads(line)
    method = request["method"]
    message = {"jsonrpc": "2.0", "id": request.get("id")}
    if method == "server/discover" and not modern:
        message["error"] = {"code": -32601, "message": "unsupported"}
    elif method == "server/discover" and modern:
        message["result"] = {"resultType":"complete", "supportedVersions":["2026-07-28"], "capabilities":caps}
    elif method == "initialize" and not modern:
        message["result"] = {"protocolVersion":"2025-11-25", "capabilities":caps,
                             "serverInfo":{"name":"local","version":"1"}}
    elif method == "notifications/initialized" and not modern:
        continue
    elif mode == "tasks-only" and method in ("tools/list", "resources/list", "prompts/list"):
        message["error"] = {"code": -32601, "message": "unsupported"}
    elif method in ("tools/list", "resources/list", "prompts/list"):
        message["result"] = {method.split("/")[0]: []}
        if modern:
            message["result"].update(resultType="complete", ttlMs=0, cacheScope="private")
    elif method == "tasks/list" and not modern and advertised:
        cursor = request.get("params", {}).get("cursor")
        assert cursor in (None, "private-next")
        if cursor and mode == "missing":
            break
        task = {"taskId": "private-task-" + str(bool(cursor)), "status": "completed",
                "statusMessage": "private-output", "ttl": 1000,
                "createdAt": "2026-01-01T00:00:00Z", "lastUpdatedAt": "2026-01-01T00:00:00Z"}
        if mode == "duplicate":
            task["taskId"] = "private-task"
        if mode == "invalid" and cursor:
            task["ttl"] = True
        if mode == "fractional" and cursor:
            task["pollInterval"] = 0.5
        message["result"] = {"tasks": [task]}
        if not cursor or mode == "repeated":
            message["result"]["nextCursor"] = "private-next"
    else:
        raise AssertionError(method)
    payload = json.dumps(message)
    if method == "tasks/list" and cursor:
        if mode == "underflow":
            payload = payload.replace('"ttl": 1000', '"ttl": 1e-324')
        if mode == "rounded":
            payload = payload.replace('"ttl": 1000', '"ttl": 1000.00000000000000001')
        if mode == "exponent":
            payload = payload.replace('"ttl": 1000', '"ttl": 1.00e3')
        if mode == "large-integer":
            payload = payload.replace('"ttl": 1000', '"ttl": 9007199254740993.0, "pollInterval": 90071992547409930e-1')
        if mode == "large-fraction":
            payload = payload.replace('"ttl": 1000', '"ttl": 9007199254740993, "pollInterval": 9007199254740993.1')
    print(payload, flush=True)
"""


@pytest.mark.skipif(os.name == "nt", reason="network-denied containment unavailable")
@pytest.mark.parametrize(
    ("version", "advertised", "mode", "complete"),
    [
        ("modern", "yes", "normal", True),
        ("modern", "no", "normal", True),
        ("modern", "yes", "mixed", True),
        ("modern", "no", "mixed", True),
        ("legacy", "no", "normal", True),
        ("legacy", "yes", "normal", True),
        ("legacy", "yes", "tasks-only", True),
        ("legacy", "yes", "invalid", False),
        ("legacy", "yes", "fractional", False),
        ("legacy", "yes", "underflow", False),
        ("legacy", "yes", "rounded", False),
        ("legacy", "yes", "exponent", True),
        ("legacy", "yes", "large-integer", True),
        ("legacy", "yes", "large-fraction", False),
        ("legacy", "yes", "duplicate", False),
        ("legacy", "yes", "missing", False),
        ("legacy", "yes", "repeated", False),
    ],
)
def test_task_discovery(tmp_path, version, advertised, mode, complete):
    methods = []
    run = verification.run_bounded_scanner_process

    def observe_frames(raw):
        methods.extend(json.loads(line)["method"] for line in raw.splitlines())

    def observe_runner(command, **kwargs):
        # Observe the exact bytes offered to the existing bounded process
        # exchange, regardless of whether Rust or Python constructed them.
        # Keep the real containment launcher and callback, not a mock probe.
        observe_frames(kwargs["input_text"])
        advance = kwargs["stdin_exchange"]

        def observed_exchange(capture):
            outgoing, done = advance(capture)
            observe_frames(outgoing)
            return outgoing, done

        return run(command, **{**kwargs, "stdin_exchange": observed_exchange})

    with patch.object(verification, "run_bounded_scanner_process", side_effect=observe_runner):
        cases, trace = probe_mcp_stdio_server(
            tmp_path, "fixture", {"command": sys.executable, "args": ["-c", SERVER, version, advertised, mode]}
        )
    assert trace and trace.returncode == 0 and not trace.timed_out
    assert trace.discovery_complete is complete
    assert (trace.tool_inventory_sha256 is not None) is (complete and mode != "tasks-only")
    assert all(case.passed for case in cases) is complete
    assert "private-" not in repr((trace, cases))
    summary = json.loads(trace.stdout)
    assert summary[0].get("taskExtensionAdvertised", False) is (version == "modern" and advertised == "yes")
    listing = version == "legacy" and advertised == "yes"
    assert ("tasks" in trace.capabilities) is (listing and complete)
    expected = ["server/discover"]
    if version == "legacy":
        expected += ["initialize", "notifications/initialized"]
    expected += ["tools/list", "resources/list", "prompts/list"]
    if listing:
        expected += ["tasks/list", "tasks/list"]
    assert methods == expected


@pytest.mark.parametrize(
    "change",
    [
        {"status": []},
        {"taskId": " "},
        {"pollInterval": True},
        {"ttl": -1},
        {"statusMessage": []},
        {"createdAt": "yesterday"},
        {"createdAt": "2026-01-01T12:15:16+01:99"},
        {"createdAt": "2026-01-01T12:15:16+00:00:01"},
        {"ttl": float("inf")},
        {"ttl": 0.5},
        {"pollInterval": 1.25},
        {"pollInterval": float("inf")},
        {"lastUpdatedAt": None},
        {"pollInterval": -1},
    ],
)
def test_malformed_task(change):
    task = dict(
        taskId="sample",
        status="working",
        createdAt="2026-01-01T00:00:00Z",
        lastUpdatedAt="2026-01-01T00:00:00Z",
        ttl=None,
    )
    assert valid_task(task)
    assert valid_task({**task, "ttl": 0, "pollInterval": 1000.0})
    assert not valid_task({**task, **change})
