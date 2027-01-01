import base64
import hashlib
import json
import os
import sys
import time
from unittest.mock import Mock, patch

import pytest
from codex_plugin_scanner import native_mcp_discovery_stdio as stdio
from codex_plugin_scanner.integrations.scanner_process_io import ScannerProcessResult
from codex_plugin_scanner.mcp_stdio_protocol import _mcp_probe_input, _McpDiscoveryPages
from codex_plugin_scanner.native_mcp_discovery_compat import project_observed_stdio
from codex_plugin_scanner.native_mcp_discovery_session import SCHEMA
from codex_plugin_scanner.version import __version__

PROTOCOL = "2026-07-28"


def encoded(value):
    return (json.dumps(value, separators=(",", ":")) + "\n").encode()


def captures():
    first = encoded(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "resultType": "complete",
                "supportedVersions": [PROTOCOL],
                "capabilities": {"tools": {}},
                "ttlMs": 10,
                "cacheScope": "private",
            },
        }
    )
    second = first
    for ident, field in ((2, "tools"), (3, "resources"), (4, "prompts")):
        second += encoded(
            {
                "jsonrpc": "2.0",
                "id": ident,
                "result": {
                    "resultType": "complete",
                    field: [],
                    "ttlMs": 10,
                    "cacheScope": "private",
                },
            }
        )
    second += (
        b'{"jsonrpc":"2.0","method":"notifications/progress","params":{"fixture":'
        + b"[" * 160
        + b"null"
        + b"]" * 160
        + b"}}\n"
    )
    return first, second


class NativeStub:
    def __init__(self):
        self.pages = _McpDiscoveryPages(PROTOCOL)
        self.calls = []
        self.deadlines = []

    def call(self, raw, **kwargs):
        req = json.loads(raw)
        assert req["schema"] == SCHEMA, "native finalization after known depth limit"
        self.calls.append(req["operation"])
        self.deadlines.append(kwargs["deadline"])
        if req["operation"] == "begin":
            capture = b""
            write = _mcp_probe_input(PROTOCOL)
            done = False
        else:
            capture = base64.b64decode(req["capture_base64"])
            write, done = self.pages.advance(capture)
            write = write.decode()
        body = {
            "operation": req["operation"],
            "write": write,
            "done": done,
            "state": {
                "page": {
                    "sent": sorted(self.pages.sent_ids),
                    "pings": [],
                    "protocol": PROTOCOL,
                    "version": __version__,
                    "skill": {"uri": None, "request_id": None, "reads": {}},
                },
                "captured_bytes": len(capture),
                "captured_sha256": hashlib.sha256(capture).hexdigest(),
            },
        }
        return json.dumps({"schema": SCHEMA, "request_sha256": hashlib.sha256(raw).hexdigest(), "body": body}).encode()


def test_same_process_deep_capture_preserves_final_projection_without_replay():
    first, second = captures()
    native = NativeStub()
    prior = _McpDiscoveryPages(PROTOCOL)
    first_write = prior.advance(first)
    second_write = prior.advance(second)
    result = ScannerProcessResult(0, second.decode(), "synthetic", False, second, b"synthetic")
    expected = project_observed_stdio(result, prior, PROTOCOL, "fixture", None, None)
    launches = []

    def process(command, **kwargs):
        launches.append(command)
        assert kwargs["deny_network"] is True
        assert kwargs["input_text"] == _mcp_probe_input(PROTOCOL)
        kwargs["stdin_exchange_deadline"](12345.0)
        assert kwargs["stdin_exchange"](first) == first_write
        assert kwargs["stdin_exchange"](second) == second_write
        return result

    with patch.object(stdio, "run_bounded_scanner_process", side_effect=process):
        actual = stdio.probe_selected(["fixture"], "fixture", None, None, native)
    assert actual == expected
    assert native.calls == ["begin", "advance"]
    assert len(launches) == 1
    assert native.deadlines[1] == 12345.0


def test_deep_final_capture_not_advanced_if_no_callback_was_made():
    first, second = captures()
    native = NativeStub()
    prior = _McpDiscoveryPages(PROTOCOL)
    first_write = prior.advance(first)
    result = ScannerProcessResult(0, second.decode(), "", False, second, b"")
    expected = project_observed_stdio(result, prior, PROTOCOL, "fixture", None, None)
    launches = []

    def process(command, **kwargs):
        launches.append(command)
        assert kwargs["stdin_exchange"](first) == first_write
        return result

    with patch.object(stdio, "run_bounded_scanner_process", side_effect=process):
        actual = stdio.probe_selected(["fixture"], "fixture", None, None, native)
    assert actual == expected
    assert native.calls == ["begin", "advance"]
    assert len(launches) == 1


def test_changed_final_capture_after_transition_fails_without_relaunch():
    first, second = captures()
    native = NativeStub()
    launches = []

    def process(command, **kwargs):
        launches.append(command)
        kwargs["stdin_exchange"](first)
        kwargs["stdin_exchange"](second)
        changed = second.replace(b'"ttlMs":10', b'"ttlMs":11', 1)
        assert changed != second
        return ScannerProcessResult(0, changed.decode(), "", False, changed, b"")

    with patch.object(stdio, "run_bounded_scanner_process", side_effect=process):
        cases, trace = stdio.probe_selected(["fixture"], "fixture", None, None, native)
    assert trace is None and not cases[0].passed
    assert native.calls == ["begin", "advance"]
    assert len(launches) == 1


def test_native_route_uses_the_existing_bounded_process_callable():
    first, second = captures()
    native = NativeStub()
    prior = _McpDiscoveryPages(PROTOCOL)
    first_write = prior.advance(first)
    second_write = prior.advance(second)
    result = ScannerProcessResult(0, second.decode(), "", False, second, b"")
    expected = project_observed_stdio(result, prior, PROTOCOL, "fixture", None, None)

    def process(command, **kwargs):
        assert kwargs["deny_network"] is True
        assert kwargs["stdin_exchange"](first) == first_write
        assert kwargs["stdin_exchange"](second) == second_write
        return result

    with patch.object(stdio, "run_bounded_scanner_process", side_effect=AssertionError("unexpected alternate launch")):
        actual = stdio.probe_selected(["fixture"], "fixture", None, None, native, process_runner=process)
    assert actual == expected
    assert native.calls == ["begin", "advance"]


@pytest.mark.skipif(os.name != "posix", reason="passive scanner exchange requires POSIX")
def test_bounded_runner_supplies_its_exact_exchange_deadline(monkeypatch):
    from codex_plugin_scanner.integrations import scanner_subprocess as runner

    observed = []
    process = Mock(returncode=0)
    process.stdin.fileno.return_value = 42

    # Isolate the launch and drain mechanics; exercise the actual runner's
    # deadline construction and handoff without starting a process.
    def exchange(fd, initial, capture, thread, deadline, callback):
        assert observed == [deadline]
        assert fd == 42 and initial == b"start\n"
        assert callback(b"fixture\n") == (b"", True)
        capture.extend(b"fixture\n")
        return False

    monkeypatch.setattr(runner, "_spawn_scanner_process", lambda *args, **kwargs: process)
    monkeypatch.setattr(runner, "_start_bounded_drain", lambda *args: Mock())
    monkeypatch.setattr(runner, "_finish_bounded_drain", lambda *args: None)
    monkeypatch.setattr(runner, "_wait_for_posix_leader_without_reaping", lambda *args: True)
    monkeypatch.setattr(runner, "_terminate_process_group", lambda *args: None)
    monkeypatch.setattr(runner, "_run_stdin_exchange", exchange)

    before = time.monotonic()
    result = runner.run_bounded_scanner_process(
        [sys.executable, "-c", "pass"],
        env=runner.scrubbed_scanner_env(),
        timeout_seconds=5,
        input_text="start\n",
        stdin_exchange=lambda capture: (b"", capture == b"fixture\n"),
        stdin_exchange_deadline=observed.append,
    )
    assert len(observed) == 1 and before + 5 <= observed[0] <= time.monotonic() + 5
    assert result.returncode == 0 and not result.timed_out and result.stdout_bytes == b"fixture\n"


@pytest.mark.parametrize(("expired", "changed"), [(True, False), (True, True), (False, False)])
def test_callback_deadline_preserves_bound_capture_and_never_relaunches(expired, changed):
    from dataclasses import asdict

    from codex_plugin_scanner.native_mcp_discovery_transport import (
        DiscoveryDeadlineExpiredError,
        DiscoveryUnavailableError,
    )

    first, _ = captures()
    native = NativeStub()
    calls = []
    original = native.call

    def transport(raw, **kwargs):
        if json.loads(raw)["operation"] == "advance":
            raise (
                DiscoveryDeadlineExpiredError("fixture deadline")
                if expired
                else DiscoveryUnavailableError("fixture failure")
            )
        return original(raw, **kwargs)

    native.call = transport

    def process(command, **kwargs):
        calls.append(command)
        assert kwargs["stdin_exchange"](first) == (b"", True)
        final = first.replace(b'"ttlMs":10', b'"ttlMs":11') if changed else first
        assert (final != first) is changed
        return ScannerProcessResult(0, final.decode(), "", False, final, b"")

    def finish(call, state, capture, name, returncode, timed_out, stderr, attempted_modern, origin):
        assert state["captured_bytes"] == 0
        assert capture == first and timed_out is True and attempted_modern is True
        observed = ScannerProcessResult(returncode, capture.decode(), stderr.decode(), timed_out, capture, stderr)
        cases, trace = project_observed_stdio(observed, _McpDiscoveryPages(PROTOCOL), PROTOCOL, name, None, origin)
        return json.loads(json.dumps({"cases": [asdict(case) for case in cases], "trace": asdict(trace)}))

    with patch.object(stdio, "finalize", side_effect=finish) as finalized:
        cases, trace = stdio.probe_selected(["fixture"], "fixture", None, None, native, process_runner=process)
    assert len(calls) == 1 and not all(case.passed for case in cases)
    if expired and not changed:
        assert finalized.call_count == 1 and trace is not None
        assert trace.timed_out and trace.captured_stdout_bytes == len(first) and not trace.discovery_complete
    else:
        assert finalized.call_count == 0 and trace is None


def test_complete_before_deadline_is_not_discarded():
    from dataclasses import asdict

    first, deep = captures()
    second = b"\n".join(deep.splitlines()[:-1]) + b"\n"
    native = NativeStub()
    prior = _McpDiscoveryPages(PROTOCOL)
    first_write = prior.advance(first)
    second_write = prior.advance(second)
    result = ScannerProcessResult(0, second.decode(), "", False, second, b"")
    expected = project_observed_stdio(result, prior, PROTOCOL, "fixture", None, None)
    assert expected[1].discovery_complete

    def process(command, **kwargs):
        assert kwargs["stdin_exchange"](first) == first_write
        assert kwargs["stdin_exchange"](second) == second_write
        return result

    def finish(call, state, capture, name, returncode, timed_out, stderr, attempted_modern, origin):
        assert capture == second and timed_out is False
        cases, trace = expected
        return json.loads(json.dumps({"cases": [asdict(case) for case in cases], "trace": asdict(trace)}))

    with patch.object(stdio, "finalize", side_effect=finish):
        actual = stdio.probe_selected(["fixture"], "fixture", None, None, native, process_runner=process)
    assert actual == expected
