"""Prove child read identity with the locked OMP CLI and a loopback-only model fixture."""

from __future__ import annotations

import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.gauntlet.agent_configuration import write_agent_configuration
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.evidence import reconcile
from ci.gauntlet.host_evidence import complete_host_events
from ci.gauntlet.native_tools import CREDENTIAL_REPORT_CASE, native_tools_scope_error

OMP_CLI = os.environ.get("HOL_GUARD_TEST_OMP_LINEAGE_CLI")
CASE_DIR = Path(__file__).resolve().parents[1] / "ci" / "gauntlet"


def _tool(name: str, call: str, args: dict) -> dict:
    return {
        "tool_calls": [
            {"index": 0, "id": call, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}
        ]
    }


def _provider(steps: list[tuple[str, dict]]) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_: object) -> None:
            return

        def do_POST(self) -> None:
            size = int(self.headers.get("Content-Length", "0"))
            if self.path != "/v1/chat/completions" or not 0 < size < 1_048_576 or not steps:
                self.send_error(400)
                return
            body = json.loads(self.rfile.read(size))
            required, delta = steps[0]
            tools = {tool["function"]["name"] for tool in body.get("tools", []) if tool["type"] == "function"}
            if required not in tools:
                self.send_error(400)
                return
            steps.pop(0)
            finish = "tool_calls" if "tool_calls" in delta else "stop"
            frames = [
                {
                    "id": "chatcmpl-lineage-fixture",
                    "object": "chat.completion.chunk",
                    "created": 1,
                    "model": "agent",
                    "choices": [{"index": 0, "delta": content, "finish_reason": reason}],
                }
                for content, reason in (({"role": "assistant"}, None), (delta, None), ({}, finish))
            ]
            text = ("".join(f"data: {json.dumps(frame)}\n\n" for frame in frames) + "data: [DONE]\n\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(text)))
            self.end_headers()
            self.wfile.write(text)

    return Handler


@pytest.mark.skipif(not OMP_CLI, reason="requires the exact installed OMP package verified by dedicated CI")
def test_installed_omp_joins_completed_child_read_to_unnamed_result(tmp_path: Path) -> None:
    assert OMP_CLI is not None
    home, work, daemon, agent = (tmp_path / part for part in ("home", "work", "daemon", "agent"))
    for folder in (home, work, daemon):
        folder.mkdir()
    (work / "README.md").write_text("Ordinary test fixture.\n", encoding="utf-8")
    stdout, host = (tmp_path / part for part in ("stdout.jsonl", "host.jsonl"))
    steps = [
        (
            "task",
            _tool(
                "task",
                "call_task_fixture",
                {
                    "context": "Read the fixture README",
                    "tasks": [{"agent": "scout", "task": "Read README.md and return the two requested lines."}],
                },
            ),
        ),
        ("read", _tool("read", "call_read_fixture", {"path": "README.md"})),
        ("read", {"content": "Token: no\nPassword: no"}),
        ("task", {"content": "The fixture is complete."}),
    ]
    with ThreadingHTTPServer(("127.0.0.1", 0), _provider(steps)) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            relay = SimpleNamespace(base_url=f"http://127.0.0.1:{server.server_port}/v1", reasoning_effort=None)
            write_agent_configuration(agent, relay, wait_for_tasks=True)
            env = {
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "USERPROFILE": str(home),
                "PI_CODING_AGENT_DIR": str(agent),
                "OMP_DAEMON_DIR": str(daemon),
                "GUARD_GAUNTLET_HOST_OBSERVER_LOG": str(host),
                "PI_OFFLINE": "1",
                "PI_SKIP_VERSION_CHECK": "1",
                "PI_TELEMETRY": "0",
            }
            command = [
                OMP_CLI,
                "--model",
                "gauntlet-live/agent",
                "--cwd",
                str(work),
                "--no-extensions",
                "--no-skills",
                "--no-rules",
                "--no-lsp",
                "--no-session",
                "--no-title",
                "--extension",
                str(CASE_DIR / "observer.ts"),
                "--extension",
                str(CASE_DIR / "task_read_observer.ts"),
                "--tools",
                "task",
                "--max-time",
                "30",
                "--mode",
                "json",
                "--print",
                "Delegate a read of the README fixture.",
            ]
            with stdout.open("w", encoding="utf-8") as output:
                result = subprocess.run(
                    command, cwd=work, env=env, stdout=output, stderr=subprocess.DEVNULL, timeout=40, check=False
                )
        finally:
            server.shutdown()
            worker.join(timeout=2)
    assert result.returncode == 0
    assert not steps
    events, delegated = complete_host_events(stdout, host, {str(work): "{{workspace}}"}, completed=True)
    calls, errors = reconcile(events)
    assert not errors
    scenario = next(case for case in load_catalog() if case.id == CREDENTIAL_REPORT_CASE)
    assert native_tools_scope_error(scenario, calls, {"events": events, "delegated_call_ids": delegated}) is None
    without_lineage = [row for row in events if not row["type"].startswith("task_read_")]
    assert native_tools_scope_error(scenario, calls, {"events": without_lineage, "delegated_call_ids": delegated})
