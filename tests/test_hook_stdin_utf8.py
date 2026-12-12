"""Hook stdin is UTF-8 even when the console code page is not (Windows cp1252).

The Claude hook launcher no longer reads the body in Python: the native
command inherits this call's stdio and reads the bytes itself, so that
harness's passthrough is held by
`rust/crates/guard-runtime/src/claude_hook_bridge_tests.rs`.
"""

from __future__ import annotations

import io
import json
import time
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_payload_facts
from codex_plugin_scanner.guard.cli import commands_hook
from codex_plugin_scanner.guard.cli.commands_support_hook_payload_loader import (
    load_hook_payload,
    read_hook_payload_text,
    read_stdin_text,
)
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.store import GuardStore

_PAYLOAD = {"hook_event_name": "PreToolUse", "tool_input": {"file_path": "C:/Users/zoë/café.txt"}}


def _cp1252_stdin(text: str) -> io.TextIOWrapper:
    return io.TextIOWrapper(io.BytesIO(text.encode("utf-8")), encoding="cp1252")


def test_read_stdin_text_decodes_utf8_under_cp1252_locale(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", _cp1252_stdin("\ufeff" + json.dumps(_PAYLOAD, ensure_ascii=False)))

    text, oversized = read_stdin_text(4096)

    assert not oversized
    assert json.loads(text) == _PAYLOAD


def test_read_stdin_text_limits_bytes_not_characters(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", _cp1252_stdin("é" * 3))

    assert read_stdin_text(5)[1]
    monkeypatch.setattr("sys.stdin", _cp1252_stdin("é" * 3))
    assert read_stdin_text(6) == ("ééé", False)


def test_read_stdin_text_accepts_text_only_streams(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("é" * 3))

    assert read_stdin_text(5) == ("ééé", True)


def test_fallback_hook_payload_loader_decodes_utf8(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", _cp1252_stdin(json.dumps(_PAYLOAD, ensure_ascii=False)))

    payload = load_hook_payload(None)

    assert payload == _PAYLOAD


def test_fallback_decodes_the_same_captured_file_contents(tmp_path: Path) -> None:
    path = tmp_path / "hook.json"
    path.write_text(json.dumps(_PAYLOAD, ensure_ascii=False), encoding="utf-8")
    captured_text = read_hook_payload_text(str(path))
    path.write_text("{}", encoding="utf-8")

    assert load_hook_payload(str(path), captured_text=captured_text) == _PAYLOAD


def test_native_cli_input_reads_relative_event_file_in_the_caller_directory(
    native_hook_force: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert native_hook_force.parent != tmp_path
    monkeypatch.chdir(tmp_path)
    path = Path("événement.json")
    path.write_bytes(("\r\n" + json.dumps(_PAYLOAD, ensure_ascii=False)).encode())
    assert native_runtime_status().compatible
    # This test covers the subprocess's path resolution. The scheduling
    # limits are tested with a controlled clock below.
    monkeypatch.setattr(native_payload_facts, "_CLI_EVENT_FILE_CAPTURE_LIMIT_SECONDS", 2.0)
    started_at = time.monotonic()

    result = native_payload_facts.native_cli_hook_input(event_file=str(path), started_at=started_at)

    assert result is not None
    payload, (event, deadline, _) = result
    assert payload == _PAYLOAD
    assert event == "PreToolUse"
    assert deadline > started_at


def test_event_file_fallback_keeps_the_original_admission_deadline(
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

    def review(_args, *, started_at, admission, **_kwargs):
        assert started_at == 10.0
        assert admission == (None, 10.3, None)
        return 0

    monkeypatch.setattr(commands_hook, "route_native_hook", review)
    context = HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=tmp_path / "guard")
    assert (
        commands_hook._run_guard_hook_command(
            Namespace(runtime_harness="copilot", event_file=str(path)),
            guard_home=context.guard_home,
            context=context,
            store=GuardStore(context.guard_home),
        )
        == 0
    )
    assert deadlines == [10.1, 10.3]


def test_native_event_file_respects_an_expired_embedded_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {**_PAYLOAD, "guard_remaining_ms": 30}
    monkeypatch.setattr(native_payload_facts, "time", SimpleNamespace(monotonic=lambda: 10.04))
    monkeypatch.setattr(
        native_payload_facts,
        "runtime_answer",
        lambda *_args, **_kwargs: {"payload": payload, "event_name": "PreToolUse", "budget_seconds": 0.1},
    )

    result = native_payload_facts.native_cli_hook_input(event_file="hook.json", started_at=10.0)

    assert result == ({"hook_event_name": "PreToolUse"}, (None, 10.03, None))
