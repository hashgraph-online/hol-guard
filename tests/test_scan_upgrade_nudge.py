"""Scan upgrade nudge rendering: the Python layer forwards severity counts and
prints what the runtime hands back — nothing more. The decision itself is
covered by the Rust `upgrade_nudge_state` unit tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.models import ScanResult, Severity
from codex_plugin_scanner.scan_upgrade_nudge import (
    NO_UPGRADE_NUDGES_ENV,
    emit_scan_upgrade_nudge,
    upgrade_nudges_disabled,
)


@pytest.fixture(autouse=True)
def _terminal_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    # pytest captures stderr through pipes, so the terminal gate would silence
    # every case here; these tests exercise the rendering path a terminal sees.
    monkeypatch.setattr("codex_plugin_scanner.scan_upgrade_nudge.stderr_is_not_terminal", lambda: False)


def _result(critical: int = 0, high: int = 0) -> ScanResult:
    counts = {severity.value: 0 for severity in Severity}
    counts[Severity.CRITICAL.value] = critical
    counts[Severity.HIGH.value] = high
    return ScanResult(
        score=80,
        grade="B",
        categories=(),
        timestamp="2026-12-15T12:00:00+00:00",
        plugin_dir=".",
        severity_counts=counts,
    )


def _patch_runtime(monkeypatch: pytest.MonkeyPatch, outcome: object) -> dict[str, Any]:
    """Capture exactly what the renderer forwards to the native command."""
    captured: dict[str, Any] = {}

    def fake_state(guard_home: Path, op: str, *, now: str, **fields: object) -> object:
        captured["guard_home"] = guard_home
        captured["op"] = op
        captured["now"] = now
        captured["fields"] = fields
        return outcome

    from codex_plugin_scanner.guard import native_upgrade_nudge_state

    monkeypatch.setattr(native_upgrade_nudge_state, "native_upgrade_nudge_state", fake_state)
    return captured


def test_high_severity_pass_forwards_counts_and_prints_the_runtime_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    captured = _patch_runtime(
        monkeypatch,
        {
            "show": True,
            "reason": "shown",
            "nudge": {
                "surface": "scan_result",
                "url": "https://hol.org/guard/protect",
                "text": "2 high-severity findings in one pass. Guard Cloud watches continuously.",
            },
        },
    )
    emit_scan_upgrade_nudge(_result(critical=1, high=1), guard_home=tmp_path, environ={})
    assert captured["op"] == "scan_result"
    assert captured["fields"]["critical"] == 1
    assert captured["fields"]["high"] == 1
    err = capsys.readouterr().err
    assert "hint: 2 high-severity findings" in err


def test_a_refusal_prints_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_runtime(monkeypatch, {"show": False, "reason": "rate_limited"})
    emit_scan_upgrade_nudge(_result(high=3), guard_home=tmp_path, environ={})
    assert capsys.readouterr().err == ""


def test_a_runtime_failure_never_reaches_the_scan_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from codex_plugin_scanner.guard import native_upgrade_nudge_state

    def raise_unavailable(guard_home: Path, op: str, *, now: str, **fields: object) -> object:
        raise native_upgrade_nudge_state.UpgradeNudgeStateError

    monkeypatch.setattr(native_upgrade_nudge_state, "native_upgrade_nudge_state", raise_unavailable)
    emit_scan_upgrade_nudge(_result(high=3), guard_home=tmp_path, environ={})
    assert capsys.readouterr().err == ""


def test_an_unexpected_exception_never_reaches_the_scan_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from codex_plugin_scanner.guard import native_upgrade_nudge_state

    def explode(guard_home: Path, op: str, *, now: str, **fields: object) -> object:
        raise RuntimeError("sqlite exploded")

    monkeypatch.setattr(native_upgrade_nudge_state, "native_upgrade_nudge_state", explode)
    emit_scan_upgrade_nudge(_result(high=3), guard_home=tmp_path, environ={})
    assert capsys.readouterr().err == ""


def test_the_env_opt_out_never_calls_the_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []

    def record(guard_home: Path, op: str, *, now: str, **fields: object) -> object:
        calls.append(op)
        return {"show": True, "nudge": {"text": "should never render"}}

    from codex_plugin_scanner.guard import native_upgrade_nudge_state

    monkeypatch.setattr(native_upgrade_nudge_state, "native_upgrade_nudge_state", record)
    emit_scan_upgrade_nudge(_result(high=3), guard_home=tmp_path, environ={NO_UPGRADE_NUDGES_ENV: "1"})
    assert calls == []


def test_opt_out_truthiness() -> None:
    assert upgrade_nudges_disabled({NO_UPGRADE_NUDGES_ENV: "1"})
    assert upgrade_nudges_disabled({NO_UPGRADE_NUDGES_ENV: "true"})
    assert upgrade_nudges_disabled({NO_UPGRADE_NUDGES_ENV: "yes"})
    assert not upgrade_nudges_disabled({NO_UPGRADE_NUDGES_ENV: "0"})
    assert not upgrade_nudges_disabled({NO_UPGRADE_NUDGES_ENV: "false"})
    assert not upgrade_nudges_disabled({})
    assert not upgrade_nudges_disabled({NO_UPGRADE_NUDGES_ENV: ""})


def test_a_malformed_nudge_payload_prints_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_runtime(monkeypatch, {"show": True, "nudge": {"url": "https://hol.org/guard/protect"}})
    emit_scan_upgrade_nudge(_result(high=1), guard_home=tmp_path, environ={})
    assert capsys.readouterr().err == ""


def test_a_clean_scan_never_calls_the_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []

    def record(guard_home: Path, op: str, *, now: str, **fields: object) -> object:
        calls.append(op)
        return {"show": True, "nudge": {"text": "should never render"}}

    from codex_plugin_scanner.guard import native_upgrade_nudge_state

    monkeypatch.setattr(native_upgrade_nudge_state, "native_upgrade_nudge_state", record)
    emit_scan_upgrade_nudge(_result(critical=0, high=0), guard_home=tmp_path, environ={})
    assert calls == []


def test_a_non_terminal_stderr_never_calls_the_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []
    monkeypatch.setattr("codex_plugin_scanner.scan_upgrade_nudge.stderr_is_not_terminal", lambda: True)

    def record(guard_home: Path, op: str, *, now: str, **fields: object) -> object:
        calls.append(op)
        return {"show": True, "nudge": {"text": "should never render"}}

    from codex_plugin_scanner.guard import native_upgrade_nudge_state

    monkeypatch.setattr(native_upgrade_nudge_state, "native_upgrade_nudge_state", record)
    emit_scan_upgrade_nudge(_result(high=3), guard_home=tmp_path, environ={})
    assert calls == []


def test_a_broken_stderr_consumer_does_not_raise(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_runtime(
        monkeypatch,
        {"show": True, "nudge": {"text": "line the pipe will not take"}},
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.scan_upgrade_nudge.emit_hint",
        lambda _text: (_ for _ in ()).throw(BrokenPipeError("closed")),
    )
    emit_scan_upgrade_nudge(_result(high=1), guard_home=tmp_path, environ={})
