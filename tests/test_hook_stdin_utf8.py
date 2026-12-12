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
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.cli.commands_support_hook_payload_loader import (
    load_hook_payload,
    read_hook_payload_text,
    read_stdin_text,
)
from codex_plugin_scanner.guard.native_payload_facts import native_cli_hook_input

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
    started_at = time.monotonic()

    result = native_cli_hook_input(event_file=str(path), started_at=started_at)

    assert result is not None
    payload, (event, deadline, _) = result
    assert payload == _PAYLOAD
    assert event == "PreToolUse"
    assert deadline > started_at
