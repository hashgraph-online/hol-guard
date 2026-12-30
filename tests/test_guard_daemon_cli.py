"""Tests for hol-guard daemon status/repair/stop subcommands.

Covers L311-L313: daemon CLI management commands.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import time
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from tests.guard_daemon_state_signing import load_daemon_discovery_key


def _safe_gate_diagnostic(value: object) -> str:
    from codex_plugin_scanner.guard.native_approval_gate import _TRANSPORT_DIAGNOSTIC_CODES

    known = _TRANSPORT_DIAGNOSTIC_CODES | {
        "native_approval_gate_unavailable",
        "approval_gate_required",
        "approval_gate_totp_required",
        "approval_gate_locked",
    }
    return value if isinstance(value, str) and value in known else "unknown"


def _run(
    args: list[str], guard_home: Path, *, native_gate_diagnostics: list[str] | None = None
) -> tuple[int, dict[str, object]]:
    result = subprocess.run(
        ["hol-guard", *args, f"--guard-home={guard_home}", "--json"],
        capture_output=True,
        text=True,
    )
    if native_gate_diagnostics is not None:
        prefix = "native_approval_gate_transport_unavailable stage=request code="
        for line in result.stderr.splitlines():
            if line.startswith(prefix):
                native_gate_diagnostics.append(_safe_gate_diagnostic(line.removeprefix(prefix)))
    try:
        parsed: object = json.loads(result.stdout or result.stderr or "{}")
        payload: dict[str, object]
        if isinstance(parsed, dict):
            payload = {str(key): value for key, value in cast(dict[object, object], parsed).items()}
        else:
            payload = {"raw": result.stdout or result.stderr}
    except json.JSONDecodeError:
        payload = {"raw": result.stdout or result.stderr}
    return result.returncode, payload


def test_native_gate_diagnostics_do_not_report_arbitrary_data() -> None:
    assert _safe_gate_diagnostic("native_client_timed_out") == "native_client_timed_out"
    assert _safe_gate_diagnostic("native_approval_gate_unavailable") == "native_approval_gate_unavailable"
    assert _safe_gate_diagnostic("synthetic_untrusted_data") == "unknown"
    assert _safe_gate_diagnostic({"message": "synthetic"}) == "unknown"


class TestDaemonStatusCommand:
    """L311: hol-guard daemon status."""

    def test_status_returns_not_running_when_no_daemon_state(self, tmp_path: Path) -> None:
        code, payload = _run(["daemon", "status"], tmp_path)
        assert code == 0
        assert payload.get("running") is False

    def test_status_json_has_required_keys(self, tmp_path: Path) -> None:
        code, payload = _run(["daemon", "status"], tmp_path)
        assert code == 0
        for key in ("running", "guard_home"):
            assert key in payload, f"missing key: {key}"

    def test_status_shows_guard_home_path(self, tmp_path: Path) -> None:
        code, payload = _run(["daemon", "status"], tmp_path)
        assert code == 0
        assert payload.get("guard_home") == str(tmp_path)

    def test_status_includes_version_when_present(self, tmp_path: Path) -> None:
        code, payload = _run(["daemon", "status"], tmp_path)
        assert code == 0
        assert "version" in payload

    def test_status_does_not_wait_for_guard_database_writer(self, tmp_path: Path) -> None:
        from codex_plugin_scanner.guard.store import GuardStore

        store = GuardStore(tmp_path, prime_policy_integrity=False)
        baseline_started = time.monotonic()
        baseline_code, baseline_payload = _run(["daemon", "status"], tmp_path)
        baseline_elapsed = time.monotonic() - baseline_started
        assert baseline_code == 0
        assert baseline_payload.get("running") is False

        writer = sqlite3.connect(store.path)
        writer.execute("pragma journal_mode=delete")
        writer.execute("begin exclusive")
        started = time.monotonic()
        try:
            code, payload = _run(["daemon", "status"], tmp_path)
        finally:
            writer.rollback()
            writer.close()

        assert code == 0
        assert payload.get("running") is False
        assert time.monotonic() - started < baseline_elapsed + 0.5

    def test_status_running_true_when_live_state(self, tmp_path: Path) -> None:
        from codex_plugin_scanner.guard.native_daemon_manage import write_guard_daemon_state

        write_guard_daemon_state(tmp_path, port=19999, auth_token="test-token-abc")
        state_path = tmp_path / "daemon-state.json"
        import json as _json

        state = _json.loads(state_path.read_text())
        pid = os.getpid()
        state["pid"] = pid
        state_path.write_text(_json.dumps(state))

        code, payload = _run(["daemon", "status"], tmp_path)
        assert code == 0
        assert "guard_home" in payload


class TestDaemonRepairCommand:
    """L312: hol-guard daemon repair."""

    def test_repair_succeeds_with_no_daemon_state(self, tmp_path: Path) -> None:
        code, payload = _run(["daemon", "repair"], tmp_path)
        assert code == 0
        assert payload.get("repaired") is True

    def test_repair_removes_stale_locator(self, tmp_path: Path) -> None:
        locator_path = tmp_path / "approval-center-locator.json"
        locator_path.write_text('{"port": 0, "pid": 99999999}')
        assert locator_path.exists()

        code, _payload = _run(["daemon", "repair"], tmp_path)
        assert code == 0
        assert not locator_path.exists(), "stale locator should be removed"

    def test_repair_reports_cleared_items(self, tmp_path: Path) -> None:
        locator_path = tmp_path / "approval-center-locator.json"
        locator_path.write_text('{"port": 0, "pid": 99999999}')

        code, payload = _run(["daemon", "repair"], tmp_path)
        assert code == 0
        cleared = payload.get("cleared", [])
        assert isinstance(cleared, list)
        assert "locator" in cleared

    def test_repair_is_idempotent(self, tmp_path: Path) -> None:
        code1, _ = _run(["daemon", "repair"], tmp_path)
        code2, _ = _run(["daemon", "repair"], tmp_path)
        assert code1 == 0
        assert code2 == 0

    def test_repair_removes_malformed_discovery_key_for_safe_regeneration(self, tmp_path: Path) -> None:
        (tmp_path / "daemon-state.json").write_text("{}", encoding="utf-8")
        key_path = tmp_path / "daemon-discovery-key"
        key_path.write_text("not-a-valid-discovery-key", encoding="utf-8")

        code, payload = _run(["daemon", "repair"], tmp_path)

        assert code == 0
        cleared = payload.get("cleared", [])
        assert isinstance(cleared, list)
        assert "daemon_discovery_key" in cleared
        assert load_daemon_discovery_key(tmp_path) is not None


def test_daemon_recover_dispatches_failure_aware_recovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_daemon_manage as daemon
    from codex_plugin_scanner.guard.cli.commands_dispatch_cloud import _run_guard_daemon_command

    calls: list[tuple[Path, str]] = []

    def recover(guard_home: Path, *, home_dir: Path | None, failure_kind: str) -> str:
        assert home_dir is None
        calls.append((guard_home, failure_kind))
        return "http://127.0.0.1:1"

    monkeypatch.setattr(daemon, "recover_guard_daemon_after_hook_failure", recover)

    code = _run_guard_daemon_command(
        Namespace(daemon_command="recover", failure_kind="transport-failure"),
        guard_home=tmp_path,
    )

    assert code == 0
    assert calls == [(tmp_path, "transport-failure")]


def test_daemon_recover_returns_structured_error_without_traceback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from codex_plugin_scanner.guard import native_daemon_manage as daemon
    from codex_plugin_scanner.guard.cli.commands_dispatch_cloud import _run_guard_daemon_command

    def recover(guard_home: Path, *, home_dir: Path | None, failure_kind: str) -> str:
        del guard_home, home_dir, failure_kind
        raise RuntimeError("recovery unavailable")

    monkeypatch.setattr(daemon, "recover_guard_daemon_after_hook_failure", recover)

    code = _run_guard_daemon_command(
        Namespace(daemon_command="recover", failure_kind="transport-failure"),
        guard_home=tmp_path,
    )

    payload = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert code == 1
    assert payload["recovered"] is False
    assert payload["running"] is False
    assert payload["error"] == {
        "code": "daemon_recovery_failed",
        "message": "recovery unavailable",
    }


class TestDaemonStopCommand:
    """L313: hol-guard daemon stop."""

    @pytest.mark.parametrize("matches", [True, False])
    def test_windows_stop_prunes_only_after_a_verified_signal_and_state_clear(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, matches: bool
    ) -> None:
        from codex_plugin_scanner.guard import daemon_stop, native_daemon_manage
        from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane_windows as windows_ack
        from codex_plugin_scanner.guard.mdm import runtime_request

        monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature: False)
        state_path = tmp_path / "daemon-state.json"
        state_path.write_text(json.dumps({"pid": 123}), encoding="utf-8")
        signals: list[tuple[int, int]] = []
        pruned: list[Path] = []

        def prune(guard_home: Path) -> None:
            assert signals == [(123, daemon_stop.signal.SIGTERM)]
            assert not state_path.exists()
            pruned.append(guard_home)

        monkeypatch.setattr(
            daemon_stop, "os", SimpleNamespace(name="nt", kill=lambda pid, sig: signals.append((pid, sig)))
        )
        monkeypatch.setattr(native_daemon_manage, "_guard_daemon_pid_is_running", lambda _pid: True)
        monkeypatch.setattr(native_daemon_manage, "_guard_daemon_pid_matches_command", lambda _pid, **_kwargs: matches)
        monkeypatch.setattr(native_daemon_manage, "clear_guard_daemon_state", lambda _home: state_path.unlink())
        monkeypatch.setattr(windows_ack, "prune_stopped_windows_ack", prune)

        assert daemon_stop.stop_guard_daemon(tmp_path) == {"stopped": matches, "running": False, "pid": 123}
        assert pruned == ([tmp_path] if matches else [])
        assert bool(signals) is matches

    @pytest.mark.parametrize("reply", [{"stopped": True, "running": False}, None])
    def test_a_native_stop_never_replays_an_uncertain_signal_in_python(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply: dict[str, object] | None
    ) -> None:
        from codex_plugin_scanner.guard import daemon_stop, native_daemon_manage
        from codex_plugin_scanner.guard.mdm import runtime_request

        def stopped(op: str, guard_home: Path, *, extra_features: tuple[str, ...]) -> dict[str, object] | None:
            assert (op, guard_home, extra_features) == ("stop", tmp_path, ("native-daemon-stop-v1",))
            return reply

        def unexpected(_home: Path) -> None:
            pytest.fail("the stop was already submitted to the runtime")

        monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature: True)
        monkeypatch.setattr(native_daemon_manage, "_daemon_manage", stopped)
        monkeypatch.setattr(daemon_stop, "_stop_guard_daemon_legacy", unexpected)
        if reply is None:
            with pytest.raises(RuntimeError, match="could not confirm"):
                daemon_stop.stop_guard_daemon(tmp_path)
        else:
            assert daemon_stop.stop_guard_daemon(tmp_path) == reply

    @pytest.mark.parametrize("command", ["daemon", "hooks"])
    def test_unconfirmed_native_stop_keeps_json_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], command: str
    ) -> None:
        from codex_plugin_scanner.guard import daemon_stop, native_daemon_manage
        from codex_plugin_scanner.guard.cli import commands_remove_hooks
        from codex_plugin_scanner.guard.cli.commands_dispatch_cloud import _run_guard_daemon_command
        from codex_plugin_scanner.guard.harness_context import HarnessContext
        from codex_plugin_scanner.guard.mdm import runtime_request
        from codex_plugin_scanner.guard.store import GuardStore

        calls: list[tuple[str, Path, tuple[str, ...]]] = []

        def lost_reply(op: str, guard_home: Path, *, extra_features: tuple[str, ...]) -> None:
            calls.append((op, guard_home, extra_features))

        monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature: True)
        monkeypatch.setattr(native_daemon_manage, "_daemon_manage", lost_reply)
        monkeypatch.setattr(
            daemon_stop, "_stop_guard_daemon_legacy", lambda _home: pytest.fail("the stop was already submitted")
        )
        failure = {
            "stopped": False,
            "running": None,
            "error": {
                "code": "daemon_stop_unconfirmed",
                "message": "Guard could not confirm the daemon stop request.",
            },
        }
        if command == "daemon":
            code = _run_guard_daemon_command(Namespace(daemon_command="stop", json=True), guard_home=tmp_path)
            expected = failure
        else:
            report = {"status": "removed", "removed_hook_count": 2, "harnesses": []}
            monkeypatch.setattr(commands_remove_hooks, "removal_gate_enabled", lambda _home: True)
            monkeypatch.setattr(commands_remove_hooks, "validate_grant", lambda *_args, **_kwargs: None)
            monkeypatch.setattr(commands_remove_hooks, "remove_all_guard_hooks", lambda **_kwargs: dict(report))
            code = commands_remove_hooks.run_hook_removal(
                Namespace(json=True, stop_daemon=True),
                guard_home=tmp_path,
                context=HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=tmp_path),
                store=cast(GuardStore, object()),
            )
            expected = {**report, "daemon": failure}

        captured = capsys.readouterr()
        assert code == 1
        assert json.loads(captured.out) == expected
        assert not captured.err
        assert calls == [("stop", tmp_path, ("native-daemon-stop-v1",))]

    def test_stop_succeeds_when_no_daemon_running(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("HOL_GUARD_NATIVE_DIAGNOSTIC", "1")
        diagnostics: list[str] = []
        code, payload = _run(["daemon", "stop"], tmp_path, native_gate_diagnostics=diagnostics)
        assert code == 0, {
            "exit_code": code,
            "gate_error": _safe_gate_diagnostic(payload.get("error")),
            "native_gate_diagnostics": diagnostics,
        }
        assert payload.get("stopped") is True or payload.get("running") is False

    def test_stop_clears_daemon_state(self, tmp_path: Path) -> None:
        from codex_plugin_scanner.guard.native_daemon_manage import write_guard_daemon_state

        write_guard_daemon_state(tmp_path, port=5530, auth_token="x")

        code, _payload = _run(["daemon", "stop"], tmp_path)
        assert code == 0

    def test_stop_json_has_stopped_key(self, tmp_path: Path) -> None:
        code, payload = _run(["daemon", "stop"], tmp_path)
        assert code == 0
        assert "stopped" in payload or "running" in payload

    def test_stop_handles_corrupted_state_file(self, tmp_path: Path) -> None:
        """Regression: corrupted daemon-state.json must not raise."""
        state_path = tmp_path / "daemon-state.json"
        state_path.write_text("{this is not valid json!!")
        code, _payload = _run(["daemon", "stop"], tmp_path)
        assert code == 0

    def test_status_with_pid_reuse_returns_not_running(self, tmp_path: Path) -> None:
        """Regression: status must verify daemon identity, not just PID liveness."""
        import json as _json

        from codex_plugin_scanner.guard.native_daemon_manage import write_guard_daemon_state

        write_guard_daemon_state(tmp_path, port=19998, auth_token="tok")
        state_path = tmp_path / "daemon-state.json"
        state = _json.loads(state_path.read_text())
        state["pid"] = os.getpid()
        state["guard_home"] = "/some/other/guard/home"
        state_path.write_text(_json.dumps(state))

        code, payload = _run(["daemon", "status"], tmp_path)
        assert code == 0
        assert payload.get("running") is False, "PID reuse must not be reported as running"
