"""Hook stdin is UTF-8 even when the console code page is not (Windows cp1252).

The Claude hook launcher no longer reads the body in Python: the native
command inherits this call's stdio and reads the bytes itself, so that
harness's passthrough is held by
`rust/crates/guard-runtime/src/claude_hook_bridge_tests.rs`.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import time
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_payload_facts
from codex_plugin_scanner.guard.cli import commands_hook
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.store import GuardStore

_PAYLOAD = {"hook_event_name": "PreToolUse", "tool_input": {"file_path": "C:/Users/zoë/café.txt"}}


def _cp1252_stdin(text: str) -> io.TextIOWrapper:
    return io.TextIOWrapper(io.BytesIO(text.encode("utf-8")), encoding="cp1252")


def test_embedded_stdin_decodes_utf8_under_cp1252_locale(
    native_hook_force: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", _cp1252_stdin("\ufeff" + json.dumps(_PAYLOAD, ensure_ascii=False)))
    capture = native_payload_facts.native_cli_hook_stdin(started_at=time.monotonic())
    assert capture is not None and capture.payload == _PAYLOAD


@pytest.mark.parametrize("stream", [_cp1252_stdin, io.StringIO])
@pytest.mark.parametrize("limit", [5, 6])
def test_embedded_stdin_limits_bytes_not_characters(monkeypatch: pytest.MonkeyPatch, stream, limit: int) -> None:
    monkeypatch.setattr("sys.stdin", stream("é" * 3))
    monkeypatch.setattr(native_payload_facts, "_CLI_INPUT_MAX_BYTES", limit)
    if limit == 6:
        assert native_payload_facts._embedded_stdin_bytes() == ("é" * 3).encode()
    else:
        with pytest.raises(ValueError, match="transport limit"):
            native_payload_facts._embedded_stdin_bytes()


def test_embedded_stdin_reads_through_short_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    chunks = iter([b"{}", b"extra", b""])
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=SimpleNamespace(read=lambda size: next(chunks))))
    assert native_payload_facts._embedded_stdin_bytes() == b"{}extra"


@pytest.mark.parametrize("reply", [{"input_error": "too_large"}, {}])
def test_failed_native_input_retains_only_event_metadata(monkeypatch: pytest.MonkeyPatch, reply) -> None:
    monkeypatch.setattr(native_payload_facts, "runtime_answer", lambda *args, **kwargs: reply)
    raw = json.dumps({"event": "Stop", "tool_input": {"command": "pwd"}})
    assert native_payload_facts.native_cli_hook_input(raw_text=raw, started_at=10.0) == (
        {"event": "Stop"},
        native_payload_facts.CliAdmission(None, 10.0, None),
    )


@pytest.mark.parametrize("supports_attribution", [False, True])
def test_event_file_admission_negotiates_attribution(tmp_path, monkeypatch, supports_attribution) -> None:
    from codex_plugin_scanner.guard import hook_execution_environment
    from codex_plugin_scanner.guard.runtime import harness_attribution

    event_file = str(tmp_path / "event.json")
    for name in harness_attribution.CLI_HOOK_MARKERS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CURSOR_SESSION_ID", "fixture-session")
    monkeypatch.setattr(hook_execution_environment, "cli_hook_environment_inputs", lambda: None)

    def answer(feature, command, request, **kwargs):
        assert feature == "native-hook-cli-event-file-v1"
        assert command == "hook-cli-input"
        features = (harness_attribution.CLI_ATTRIBUTION_FEATURE,) if supports_attribution else ()
        wire = json.loads(request.build(features))
        assert wire.pop("event_file") == event_file
        if supports_attribution:
            assert wire == {"attribution": {"requested_harness": "claude-code", "markers": {"CURSOR_SESSION_ID": "1"}}}
            return {"input_error": "invalid", "resolved_harness": "cursor"}
        assert not wire
        return {"input_error": "invalid"}

    monkeypatch.setattr(native_payload_facts, "runtime_answer", answer)
    _, admission = native_payload_facts.native_cli_hook_input(
        event_file=event_file, started_at=time.monotonic(), requested_harness="claude-code"
    )
    assert admission.resolved_harness == ("cursor" if supports_attribution else None)


def test_native_cli_stdin_decodes_the_inherited_pipe(native_hook_force: Path) -> None:
    raw = b'\xef\xbb\xbf \r\n{"name":"caf\xc3\xa9 \xff"}\n'
    completed = subprocess.run(
        [str(native_hook_force), "hook-cli-stdin", "--stdin", "2000"],
        input=raw,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert completed.stdout == '{"name":"café �"}\n'.encode()


def test_native_cli_stdin_admits_the_inherited_pipe(native_hook_force: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOL_GUARD_HOOK_STDIN_ENVIRONMENT", json.dumps({"PATH": "/synthetic/bin"}))
    monkeypatch.setenv(
        "HOL_GUARD_HOOK_STDIN_ATTRIBUTION",
        json.dumps({"requested_harness": "claude-code", "markers": {"CURSOR_SESSION_ID": "1"}}),
    )
    completed = subprocess.run(
        [str(native_hook_force), "hook-cli-stdin-admit", "--stdin", "2000"],
        input=json.dumps(_PAYLOAD).encode(),
        capture_output=True,
        check=True,
        timeout=5,
    )

    result = json.loads(completed.stdout)
    assert result["payload"] == _PAYLOAD
    assert result["event_name"] == "PreToolUse"
    assert result["execution_environment"]["path"] == "/synthetic/bin"
    assert 0 <= result["capture_elapsed_ms"] <= 2_000
    capabilities = native_runtime_status().capabilities
    if capabilities and "native-hook-cli-attribution-v1" in capabilities.features:
        assert result["resolved_harness"] == "cursor"


def test_native_cli_stdin_refuses_a_partial_read(native_hook_force: Path) -> None:
    with subprocess.Popen(
        [str(native_hook_force), "hook-cli-stdin", "--stdin", "300"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        assert process.stdin is not None and process.stdout is not None
        process.stdin.write(b'{"hook_event_name":')
        process.stdin.flush()
        # Leave the pipe open so the native deadline wins before EOF.
        assert process.wait(timeout=5) != 0
        assert process.stdout.read() == b""


def _mock_os_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    stream = SimpleNamespace(fileno=lambda: 0, isatty=lambda: False)
    monkeypatch.setattr(sys, "stdin", stream)
    monkeypatch.setattr(sys, "__stdin__", stream)


@pytest.mark.parametrize("feature", ["native-hook-cli-input-v1", "native-hook-cli-stdin-v1"])
def test_older_runtime_does_not_take_ownership_of_os_stdin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, feature: str
) -> None:
    _mock_os_stdin(monkeypatch)
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "runtime"),
        capabilities=SimpleNamespace(features=(feature,)),
    )
    monkeypatch.setattr(native_payload_facts, "native_runtime_status", lambda **_kwargs: status)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_runtime.native_bundled_helper_status",
        lambda **_kwargs: SimpleNamespace(available=False),
    )
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("unsupported runtime was launched"))

    assert native_payload_facts.native_cli_hook_stdin(started_at=time.monotonic()) is None


@pytest.mark.parametrize("finished_at", [10.25, 20.0])
@pytest.mark.parametrize("oversized_environment", [False, True])
def test_native_cli_stdin_uses_the_original_capture_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, finished_at: float, oversized_environment: bool
) -> None:
    from codex_plugin_scanner.guard import hook_execution_environment

    _mock_os_stdin(monkeypatch)
    native = tmp_path / "runtime"
    features = ["native-hook-cli-stdin-v1"]
    helper = tmp_path / "verified-helper"
    if oversized_environment:
        features.append("native-hook-cli-stdin-admit-v1")
        monkeypatch.setattr(
            hook_execution_environment,
            "cli_hook_environment_inputs",
            lambda: ({"PATH": "x" * (native_payload_facts._CLI_STDIN_ENVIRONMENT_MAX_BYTES + 1)}, {}),
        )
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=native),
        capabilities=SimpleNamespace(features=tuple(features)),
    )
    clock = iter([10.0, finished_at])
    monkeypatch.setattr(native_payload_facts, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    monkeypatch.setattr(native_payload_facts, "native_runtime_status", lambda **_kwargs: status)

    def bundled(*, deadline_monotonic):
        assert not oversized_environment and deadline_monotonic == 20.0
        return SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=helper),
            capabilities=SimpleNamespace(features=("native-hook-cli-stdin-admit-v1",)),
        )

    def project(*, deadline):
        assert oversized_environment and deadline == 12.1
        return {"path": "projected"}

    monkeypatch.setattr("codex_plugin_scanner.guard.native_runtime.native_bundled_helper_status", bundled)
    monkeypatch.setattr(native_payload_facts, "current_hook_execution_environment", project)

    def run(argv, *, timeout, stdin, env, **_kwargs):
        reader = native if oversized_environment else helper
        assert argv == [str(reader), "hook-cli-stdin-admit", "--stdin", "10000"]
        assert stdin is None and timeout == 10.0
        if oversized_environment:
            assert env["HOL_GUARD_HOOK_STDIN_ENVIRONMENT"] == "null"
        reply = {"payload": _PAYLOAD, "event_name": "PreToolUse", "budget_seconds": 2, "capture_elapsed_ms": 100}
        return subprocess.CompletedProcess(argv, 0, stdout=(json.dumps(reply) + "\n").encode())

    monkeypatch.setattr(subprocess, "run", run)
    result = native_payload_facts.native_cli_hook_stdin(started_at=10.0)
    if finished_at >= 20.0:
        assert result is None
    else:
        stamp: dict[str, object] | None = {"path": "projected"} if oversized_environment else None
        assert result is not None and result.payload == _PAYLOAD and result.started_at == 10.1
        assert result.admission == native_payload_facts.CliAdmission("PreToolUse", 12.1, stamp)


@pytest.mark.parametrize("complete", [False, True])
def test_cli_routes_native_stdin_without_rereading_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, complete: bool
) -> None:
    now = 10.0
    context = HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=tmp_path / "guard")

    def capture(*, started_at: float, requested_harness: str) -> native_payload_facts.NativeCliStdinCapture | None:
        nonlocal now
        assert started_at == 10.0 and requested_harness == "copilot"
        now = 12.0
        if not complete:
            return None
        admission = native_payload_facts.CliAdmission("PreToolUse", 12.3, None)
        return native_payload_facts.NativeCliStdinCapture(dict(_PAYLOAD), admission, now)

    def review(_args, *, started_at, payload, admission, **_kwargs):
        assert started_at == (12.0 if complete else 10.0)
        assert payload == (_PAYLOAD if complete else {})
        assert admission == native_payload_facts.CliAdmission("PreToolUse", 12.3 if complete else 10.0, None)
        return 0

    monkeypatch.setattr(commands_hook, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(commands_hook, "native_cli_hook_stdin", capture)
    monkeypatch.setattr(commands_hook, "native_cli_hook_input", lambda **kw: pytest.fail("duplicate admission"))
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(read=lambda *a: pytest.fail("stdin was read again")))
    monkeypatch.setattr(commands_hook, "route_native_hook", review)
    assert (
        commands_hook._run_guard_hook_command(
            Namespace(harness="copilot", event_file=None),
            guard_home=context.guard_home,
            context=context,
            store=GuardStore(context.guard_home),
        )
        == 0
    )


@pytest.mark.parametrize(
    ("remaining_ms", "expected_deadline", "expired"),
    [(None, 12.3, False), (0, 10.3, True), (30, 10.33, True), (80, 10.38, False)],
)
def test_cli_routes_combined_native_stdin_without_reopening_or_readmitting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, remaining_ms: int | None, expected_deadline: float, expired: bool
) -> None:
    from codex_plugin_scanner.guard import hook_execution_environment
    from codex_plugin_scanner.guard.runtime import harness_attribution

    _mock_os_stdin(monkeypatch)
    for name in harness_attribution.CLI_HOOK_MARKERS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CURSOR_SESSION_ID", "fixture-session")
    native = tmp_path / "runtime"
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=native),
        capabilities=SimpleNamespace(
            features=("native-hook-cli-stdin-v1", "native-hook-cli-stdin-admit-v1", "native-hook-cli-attribution-v1")
        ),
    )
    times = iter([10.0, 10.1, 10.34])
    clock = SimpleNamespace(monotonic=lambda: next(times))
    monkeypatch.setattr(commands_hook, "time", clock)
    monkeypatch.setattr(native_payload_facts, "time", clock)
    monkeypatch.setattr(native_payload_facts, "native_runtime_status", lambda **_kwargs: status)
    monkeypatch.setattr(
        hook_execution_environment, "cli_hook_environment_inputs", lambda: ({"PATH": "/synthetic/bin"}, {})
    )

    original = _PAYLOAD if remaining_ms is None else {**_PAYLOAD, "guard_remaining_ms": remaining_ms}

    def run(argv, *, stdin, env, **_kwargs):
        assert argv[:3] == [str(native), "hook-cli-stdin-admit", "--stdin"]
        assert stdin is None
        assert json.loads(env["HOL_GUARD_HOOK_STDIN_ENVIRONMENT"]) == {"PATH": "/synthetic/bin"}
        assert json.loads(env["HOL_GUARD_HOOK_STDIN_ATTRIBUTION"]) == {
            "requested_harness": "claude-code",
            "markers": {"CURSOR_SESSION_ID": "1"},
        }
        result = {
            "payload": original,
            "event_name": "PreToolUse",
            "budget_seconds": 2 if remaining_ms is None else 0.1,
            "capture_elapsed_ms": 200,
            "resolved_harness": "cursor",
        }
        return subprocess.CompletedProcess(argv, 0, stdout=(json.dumps(result) + "\n").encode())

    def reject_again(*_args, **_kwargs):
        pytest.fail("the combined native stdin response already owns capture and admission")

    def review(args, *, started_at, payload, admission, **_kwargs):
        assert args.harness == "cursor"
        assert started_at == pytest.approx(10.3)
        assert payload == ({"hook_event_name": "PreToolUse"} if expired else original)
        assert admission.deadline == pytest.approx(expected_deadline)
        assert admission == native_payload_facts.CliAdmission(
            None if expired else "PreToolUse", admission.deadline, None, resolved_harness="cursor"
        )
        return 0

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(commands_hook, "resolve_runtime_hook_harness", reject_again)
    monkeypatch.setattr(commands_hook, "native_cli_hook_input", reject_again)
    monkeypatch.setattr(commands_hook, "route_native_hook", review)
    context = HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=tmp_path / "guard")
    assert (
        commands_hook._run_guard_hook_command(
            Namespace(harness="claude-code", event_file=None),
            guard_home=context.guard_home,
            context=context,
            store=GuardStore(context.guard_home),
        )
        == 0
    )


def test_native_cli_input_reads_relative_event_file_in_the_caller_directory(
    native_hook_force: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert native_hook_force.parent != tmp_path
    monkeypatch.chdir(tmp_path)
    path = Path("événement.json")
    path.write_bytes(("\r\n" + json.dumps(_PAYLOAD, ensure_ascii=False)).encode())
    assert native_runtime_status().compatible
    started_at = time.monotonic()

    result = native_payload_facts.native_cli_hook_input(event_file=str(path), started_at=started_at)

    assert result is not None
    payload, (event, deadline, *_) = result
    assert payload == _PAYLOAD
    assert event == "PreToolUse"
    assert deadline > started_at


def test_event_file_timeout_never_reopens_the_file_or_restarts_admission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "hook.json"
    payload = {**_PAYLOAD, "guard_remaining_ms": 300}
    path.write_text(json.dumps(payload), encoding="utf-8")
    now = 10.0
    deadlines: list[float] = []

    def cold_runtime(*_positional: object, deadline: float, **_options: object) -> None:
        nonlocal now
        deadlines.append(deadline)
        now = deadline

    clock = SimpleNamespace(monotonic=lambda: now)
    monkeypatch.setattr(commands_hook, "time", clock)
    monkeypatch.setattr(native_payload_facts, "time", clock)
    monkeypatch.setattr(native_payload_facts, "runtime_answer", cold_runtime)

    def review(_args, *, started_at, admission, payload, **_kwargs):
        assert started_at == 10.0
        assert payload == {}
        assert admission == native_payload_facts.CliAdmission("PreToolUse", 20.0, None)
        return 0

    monkeypatch.setattr(commands_hook, "route_native_hook", review)
    context = HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=tmp_path / "guard")
    assert (
        commands_hook._run_guard_hook_command(
            Namespace(harness="copilot", event_file=str(path)),
            guard_home=context.guard_home,
            context=context,
            store=GuardStore(context.guard_home),
        )
        == 0
    )
    assert deadlines == [20.0]


@pytest.mark.parametrize("reason", ["too_large", "unreadable", "invalid"])
def test_native_event_file_refusal_does_not_open_the_file_in_python(
    native_hook_force: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    path = tmp_path / "event.json"
    if reason == "unreadable":
        path.mkdir()
    elif reason == "too_large":
        with path.open("wb") as stream:
            stream.truncate(native_payload_facts._CLI_INPUT_MAX_BYTES + 1)
    else:
        path.write_text("{", encoding="utf-8")

    original_open = Path.open

    def reject_python_read(candidate, *args, **kwargs):
        if candidate == path:
            pytest.fail("Python must not reopen a file the native reader accepted for processing")
        return original_open(candidate, *args, **kwargs)

    def review(_args, *, payload, admission, started_at, **_kwargs):
        assert payload == {}
        assert admission._replace(resolved_harness=None) == native_payload_facts.CliAdmission(
            "PreToolUse", started_at, None
        )
        return 2

    monkeypatch.setattr(Path, "open", reject_python_read)
    monkeypatch.setattr(commands_hook, "route_native_hook", review)
    context = HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=tmp_path / "guard")
    assert (
        commands_hook._run_guard_hook_command(
            Namespace(harness="copilot", event_file=str(path)),
            guard_home=context.guard_home,
            context=context,
            store=GuardStore(context.guard_home),
        )
        == 2
    )


def test_native_event_file_respects_an_expired_embedded_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {**_PAYLOAD, "guard_remaining_ms": 30}
    monkeypatch.setattr(native_payload_facts, "time", SimpleNamespace(monotonic=lambda: 10.04))
    monkeypatch.setattr(
        native_payload_facts,
        "runtime_answer",
        lambda *_args, **_kwargs: {"payload": payload, "event_name": "PreToolUse", "budget_seconds": 0.1},
    )

    result = native_payload_facts.native_cli_hook_input(event_file="hook.json", started_at=10.0)

    assert result == ({"hook_event_name": "PreToolUse"}, native_payload_facts.CliAdmission(None, 10.03, None))


@pytest.mark.parametrize("limit", [False, None, -1, 11, "1", float("nan")])
def test_invalid_capture_limit_expires_without_forwarding_tool_input(monkeypatch, limit):
    reply = {"payload": _PAYLOAD, "event_name": "PreToolUse", "budget_seconds": 2, "transport_seconds": limit}
    monkeypatch.setattr(native_payload_facts, "runtime_answer", lambda *_a, **_kw: reply)
    result = native_payload_facts.native_cli_hook_input(event_file="hook.json", started_at=10.0)
    assert result == ({"hook_event_name": "PreToolUse"}, native_payload_facts.CliAdmission(None, 10.0, None))


def test_capture_uses_native_transport_limit_without_reinterpreting_hints(monkeypatch, tmp_path):
    payload = {**_PAYLOAD, "cwd": str(tmp_path), "guard_remaining_seconds": 8}
    reply = {
        "payload": payload,
        "event_name": "PreToolUse",
        "budget_seconds": 0.1,
        "transport_seconds": 0.03,
        "use_payload_cwd": True,
    }
    monkeypatch.setattr(native_payload_facts, "runtime_answer", lambda *_a, **_kw: reply)
    monkeypatch.setattr(native_payload_facts, "time", SimpleNamespace(monotonic=lambda: 10.01))
    monkeypatch.setattr(native_payload_facts, "_cli_admission_wire", lambda *_a: pytest.fail("second admission"))
    result = native_payload_facts.native_cli_hook_input(event_file="hook.json", started_at=10.0)
    assert result == (payload, native_payload_facts.CliAdmission("PreToolUse", 10.03, None, tmp_path))
