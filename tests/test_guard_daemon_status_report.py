"""The public daemon status CLI is a passive and redacted lifecycle report."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from ci.guard_daemon_harness import GuardDaemonServer
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.cli import daemon_status, daemon_status_legacy
from codex_plugin_scanner.guard.cli.render import emit_guard_payload
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.redaction import redact_local_path
from codex_plugin_scanner.guard.store import GuardStore
from codex_plugin_scanner.version import __version__
from tests.guard_daemon_state_signing import authenticate_daemon_state, ensure_daemon_discovery_key

_FEATURE = "daemon-status-report-v1"


def _launch_status(home: Path, *, as_json: bool) -> int:
    cmd = ["guard", "daemon", "status", "--guard-home", str(home)]
    return main([*cmd, "--json"] if as_json else cmd)


def _assert_native_status() -> None:
    status = native_runtime_status()
    assert status.compatible and status.capabilities is not None and _FEATURE in status.capabilities.features


def _reject_legacy(*_args: object) -> dict[str, object]:
    pytest.fail("the matching native daemon-status command must not invoke its compatibility reader")


def _write_fixture(home: Path, value: dict[str, object]) -> Path:
    home.mkdir(exist_ok=True)
    state_file = home / "daemon-state.json"
    _ = state_file.write_text(json.dumps(value), encoding="utf-8")
    if os.name != "nt":
        state_file.chmod(0o600)
    return state_file


@pytest.mark.usefixtures("native_approval_reuse_runtime")
@pytest.mark.parametrize(
    ("wire_state", "expected_fields"),
    [
        (None, {}),
        ({"pid": 2_147_483_647, "port": 6174}, {"pid": 2_147_483_647, "port": 6174}),
        ({"pid": "fixture", "port": 6174}, {"port": 6174}),
        ({"pid": 2_147_483_647, "port": {"fixture": "not-a-port"}}, {"pid": 2_147_483_647}),
        ({"pid": False, "port": 70000}, {}),
    ],
)
def test_public_status_offline_reports_only_valid_stale_fields(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    wire_state: dict[str, object] | None,
    expected_fields: dict[str, object],
) -> None:
    _assert_native_status()
    home = tmp_path / "guard-home"
    home.mkdir()
    if wire_state is not None:
        _ = _write_fixture(home, wire_state)
    monkeypatch.setattr(daemon_status_legacy, "legacy_daemon_status", _reject_legacy)

    def reject_fingerprint() -> dict[str, object]:
        pytest.fail("absent and stale reports do not need the runtime fingerprint")

    monkeypatch.setattr(daemon_status, "_current_state", reject_fingerprint)
    paths = sorted(home.iterdir())
    assert _launch_status(home, as_json=True) == 0
    payload = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert payload == {
        "running": False,
        "guard_home": redact_local_path(str(home.resolve())),
        "version": __version__,
        "cli_version": __version__,
        "daemon_version": None,
        **expected_fields,
    }
    assert _launch_status(home, as_json=False) == 0
    actual_terminal = capsys.readouterr().out
    expected_terminal = io.StringIO()
    emit_guard_payload("daemon", payload, False, output_stream=expected_terminal)
    assert actual_terminal == expected_terminal.getvalue()
    assert sorted(home.iterdir()) == paths


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_public_status_does_not_claim_a_signed_state_for_another_home(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _assert_native_status()
    home = tmp_path / "guard-home"
    home.mkdir()
    # These are scratch-only discovery fixtures; the PID is a different app
    # and the signed record names a different Guard home.
    state: dict[str, object] = {
        "guard_home": str(tmp_path / "unrelated-home"),
        "pid": os.getpid(),
        "port": 6174,
        "package_version": "0.1.2",
    }
    _ = _write_fixture(home, authenticate_daemon_state(state, discovery_key=ensure_daemon_discovery_key(home)))
    assert _launch_status(home, as_json=True) == 0
    payload = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert payload["running"] is False
    assert payload["daemon_version"] is None
    assert payload["version"] == __version__
    assert "url" not in payload


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_public_status_of_owned_localhost_daemon_matches_valid_legacy_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _assert_native_status()
    user_home = tmp_path / "user-home"
    user_home.mkdir()
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setenv("USERPROFILE", str(user_home))
    monkeypatch.setenv("HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY", "1")
    home = tmp_path / "guard-home"
    daemon = GuardDaemonServer(GuardStore(home), host="127.0.0.1", port=0, home_dir=user_home)
    try:
        daemon.start()
        expected = daemon_status_legacy.legacy_daemon_status(home, __version__)
        monkeypatch.setattr(daemon_status_legacy, "legacy_daemon_status", _reject_legacy)
        assert _launch_status(home, as_json=True) == 0
        output = capsys.readouterr().out
        actual = cast(dict[str, object], json.loads(output))
        assert daemon.auth_token not in output
        # Existing Windows harness reports the pytest launcher PID, not
        # a production launcher. Compare established behavior without
        # counting a false liveness result as active coverage.
        if os.name != "nt" or expected["running"]:
            assert actual["running"] is True
            assert actual["url"] == f"http://127.0.0.1:{daemon.port}"
            assert actual["daemon_version"] == __version__
        assert actual.pop("guard_home") == redact_local_path(str(home.resolve()))
        for report in (expected, actual):
            _ = report.pop("last_lifecycle_event", None)  # background fixture timestamps can advance
        assert actual == expected
        assert actual["port"] == daemon.port
        pid = actual["pid"]
        assert isinstance(pid, int) and pid > 0
    finally:
        daemon.stop()


def test_capable_lookup_never_retries_legacy_after_bad_reply(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        daemon_status,
        "native_runtime_status",
        lambda: SimpleNamespace(available=True, compatible=True, capabilities=SimpleNamespace(features=(_FEATURE,))),
    )

    monkeypatch.setattr(daemon_status_legacy, "legacy_daemon_status", _reject_legacy)

    def bad_reply(*_args: object, **_kwargs: object) -> dict[str, object]:
        return {"running": True, "auth": "synthetic"}

    monkeypatch.setattr(daemon_status, "_daemon_manage", bad_reply)
    assert daemon_status.daemon_status_payload(tmp_path) == {
        "running": False,
        "guard_home": str(tmp_path),
        "version": __version__,
        "cli_version": __version__,
        "daemon_version": None,
    }


@pytest.mark.parametrize("fingerprint_ok", [False, True])
def test_active_status_only_uses_a_native_verified_endpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fingerprint_ok: bool
) -> None:
    monkeypatch.setattr(
        daemon_status,
        "native_runtime_status",
        lambda: SimpleNamespace(available=True, compatible=True, capabilities=SimpleNamespace(features=(_FEATURE,))),
    )
    monkeypatch.setattr(daemon_status_legacy, "legacy_daemon_status", _reject_legacy)
    observed = {
        "running": True,
        "version": __version__,
        "cli_version": __version__,
        "daemon_version": __version__,
        "pid": 123,
        "port": 6174,
    }
    identity: dict[str, object] = {"runtime_fingerprint": "example-fingerprint"}
    calls: list[dict[str, object]] = []

    def current_state() -> dict[str, object]:
        if not fingerprint_ok:
            raise RuntimeError("synthetic fingerprint failure")
        return identity

    def reply(
        operation: str, home: Path, *, args: dict[str, object], extra_features: tuple[str, ...]
    ) -> dict[str, object]:
        assert operation == "status_report"
        assert home == tmp_path
        assert extra_features == (_FEATURE,)
        calls.append(args)
        if "current" in args:
            assert args["current"] == identity
            return {**observed, "url": "http://127.0.0.1:6174"}
        return observed

    monkeypatch.setattr(daemon_status, "_current_state", current_state)
    monkeypatch.setattr(daemon_status, "_daemon_manage", reply)
    report = daemon_status.daemon_status_payload(tmp_path)
    assert report["running"] is True and report["port"] == 6174
    assert calls[0] == {"cli_version": __version__}
    if fingerprint_ok:
        assert len(calls) == 2 and report["url"] == "http://127.0.0.1:6174"
    else:
        assert len(calls) == 1 and "url" not in report


@pytest.mark.parametrize("enrichment", ["missing", "malformed", "stopped"])
def test_optional_enrichment_preserves_valid_process_observation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, enrichment: str
) -> None:
    monkeypatch.setattr(
        daemon_status,
        "native_runtime_status",
        lambda: SimpleNamespace(available=True, compatible=True, capabilities=SimpleNamespace(features=(_FEATURE,))),
    )
    monkeypatch.setattr(daemon_status_legacy, "legacy_daemon_status", _reject_legacy)
    monkeypatch.setattr(daemon_status, "_current_state", lambda: {"runtime_fingerprint": "fixture"})
    initial = {
        "running": True,
        "version": "unknown",
        "cli_version": __version__,
        "daemon_version": None,
        "pid": 123,
        "port": 6174,
    }
    stopped = {"running": False, "version": __version__, "cli_version": __version__, "daemon_version": None}
    replies = iter([initial, {"missing": None, "malformed": {"running": False}, "stopped": stopped}[enrichment]])

    def native_reply(*_args: object, **_kwargs: object) -> dict[str, object] | None:
        return next(replies)

    monkeypatch.setattr(daemon_status, "_daemon_manage", native_reply)
    report = daemon_status.daemon_status_payload(tmp_path)
    assert report == {"guard_home": str(tmp_path), **(stopped if enrichment == "stopped" else initial)}
    assert next(replies, "done") == "done"
