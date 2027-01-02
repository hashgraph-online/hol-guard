import json
import os
import sys
import time
from dataclasses import asdict
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from codex_plugin_scanner import native_mcp_discovery_stdio as stdio
from codex_plugin_scanner.integrations.scanner_process_io import ScannerProcessResult
from codex_plugin_scanner.native_mcp_discovery_transport import (
    DiscoveryDeadlineExpiredError,
    DiscoveryUnavailableError,
    PinnedDiscoveryTransport,
    select,
)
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


def oracle():
    return json.loads((Path(__file__).parent / "fixtures" / "mcp_discovery_deep_stdio.json").read_text())


class NativeRecorder:
    """Observe the real selected transport without replaying the peer."""

    def __init__(self):
        self.native = select(deadline=time.monotonic() + 15)
        assert isinstance(self.native, PinnedDiscoveryTransport)
        self.calls = []
        self.deadlines = []
        self.failure = None

    def call(self, raw, **kwargs):
        operation = json.loads(raw)["operation"]
        self.calls.append(operation)
        self.deadlines.append(kwargs["deadline"])
        if operation == "advance" and self.failure is not None:
            raise self.failure
        return self.native.call(raw, **kwargs)


def assert_projection(actual, expected):
    cases, trace = actual
    assert json.loads(json.dumps({"cases": [asdict(case) for case in cases], "trace": asdict(trace)})) == {
        "cases": expected["cases"],
        "trace": expected["trace"],
    }


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.parametrize("name", ["complete", "no_final_callback", "explicit_runner", "before_deadline"])
def test_deep_capture_uses_one_process_and_preserves_final_projection(name):
    first, second = captures()
    if name == "before_deadline":
        second = b"\n".join(second.splitlines()[:-1]) + b"\n"
    expected = oracle()[name]
    for frame in expected["writes"]:
        frame[0] = frame[0].replace('"version":"3.63.0"', f'"version":"{__version__}"')
    native = NativeRecorder()
    launches = []
    deadline = time.monotonic() + 12
    stderr = b"synthetic" if name == "complete" else b""
    result = ScannerProcessResult(0, second.decode(), stderr.decode(), False, second, stderr)

    def process(command, **kwargs):
        launches.append(command)
        assert kwargs["deny_network"] is True
        initial = oracle()["input"].replace('"version":"3.63.0"', f'"version":"{__version__}"')
        assert kwargs["input_text"] == initial
        kwargs["stdin_exchange_deadline"](deadline)
        assert kwargs["stdin_exchange"](first) == (
            expected["writes"][0][0].encode(),
            expected["writes"][0][1],
        )
        if name != "no_final_callback":
            assert kwargs["stdin_exchange"](second) == (
                expected["writes"][1][0].encode(),
                expected["writes"][1][1],
            )
        return result

    if name == "explicit_runner":
        with patch.object(
            stdio,
            "run_bounded_scanner_process",
            side_effect=AssertionError("unexpected alternate launch"),
        ):
            actual = stdio.probe_selected(["fixture"], "fixture", None, None, native, process_runner=process)
    else:
        with patch.object(stdio, "run_bounded_scanner_process", side_effect=process):
            actual = stdio.probe_selected(["fixture"], "fixture", None, None, native)
    assert_projection(actual, expected)
    assert launches == [["fixture"]]
    advances = ["advance"] if name == "no_final_callback" else ["advance", "advance"]
    assert native.calls == ["begin", *advances, "prepare", "finish"]
    assert native.deadlines[1 : 1 + len(advances)] == [deadline] * len(advances)


@pytest.mark.usefixtures("native_hook_force")
def test_changed_final_capture_after_transition_fails_without_relaunch():
    first, second = captures()
    native = NativeRecorder()
    launches = []

    def process(command, **kwargs):
        launches.append(command)
        kwargs["stdin_exchange"](first)
        kwargs["stdin_exchange"](second)
        changed = second.replace(b'"ttlMs":10', b'"ttlMs":11', 1)
        assert changed != second
        return ScannerProcessResult(0, changed.decode(), "", False, changed, b"")

    cases, trace = stdio.probe_selected(["fixture"], "fixture", None, None, native, process_runner=process)
    assert trace is None and not cases[0].passed
    assert native.calls[:3] == ["begin", "advance", "advance"]
    assert "finish" not in native.calls
    assert launches == [["fixture"]]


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


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.parametrize(("expired", "changed"), [(True, False), (True, True), (False, False)])
def test_callback_deadline_preserves_bound_capture_and_never_relaunches(expired, changed):
    first, _ = captures()
    native = NativeRecorder()
    native.failure = (
        DiscoveryDeadlineExpiredError("fixture deadline") if expired else DiscoveryUnavailableError("fixture failure")
    )
    launches = []

    def process(command, **kwargs):
        launches.append(command)
        assert kwargs["stdin_exchange"](first) == (b"", True)
        final = first.replace(b'"ttlMs":10', b'"ttlMs":11') if changed else first
        assert (final != first) is changed
        return ScannerProcessResult(0, final.decode(), "", False, final, b"")

    actual = stdio.probe_selected(["fixture"], "fixture", None, None, native, process_runner=process)
    cases, trace = actual
    assert launches == [["fixture"]] and not all(case.passed for case in cases)
    if expired and not changed:
        assert native.calls == ["begin", "advance", "prepare", "finish"]
        assert_projection(actual, oracle()["timeout"])
        assert trace is not None and trace.timed_out and trace.captured_stdout_bytes == len(first)
        assert not trace.discovery_complete
    else:
        assert native.calls == ["begin", "advance"] and trace is None
