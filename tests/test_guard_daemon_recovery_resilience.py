"""Adversarial daemon recovery coordination tests."""

# pyright: reportPrivateUsage=false, reportUnknownArgumentType=false, reportUnknownLambdaType=false

from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_daemon_manage as daemon_manager_module
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.native_daemon_launch_environment import LAUNCHER_ENV_FEATURE
from tests.daemon_recovery_lock_support import (
    LOCK_TIMEOUT,
    hold_recovery_lock,
    native_recovery_without_launch,
    recovery_requested,
)


@pytest.fixture(autouse=True)
def _stub_locator_publish(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        daemon_manager_module,
        "publish_approval_center_locator",
        lambda _home, _url: None,
    )


def _old_generation() -> dict[str, object]:
    return {"started_at": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()}


def _recent_generation() -> dict[str, object]:
    return {"started_at": datetime.now(timezone.utc).isoformat()}


def test_recovery_lock_serializes_separate_processes(tmp_path: Path) -> None:
    # Establish real contention rather than infer it from process scheduling.
    blocked_home = tmp_path / "blocked-guard-home"
    with hold_recovery_lock(blocked_home):
        blocked = native_recovery_without_launch(blocked_home, 250)
        assert blocked == {"error": LOCK_TIMEOUT, "kind": "runtime", "code": "daemon_unavailable"}
        assert recovery_requested(blocked_home)

    # Independently preserve the in-flight request's post-release progress.
    guard_home = tmp_path / "guard-home"
    with ThreadPoolExecutor(max_workers=1) as executor:
        with hold_recovery_lock(guard_home):
            deadline = time.monotonic() + 3.0
            recovery = executor.submit(native_recovery_without_launch, guard_home, 5000)
            while not recovery_requested(guard_home):
                assert time.monotonic() < deadline and not recovery.done(), (
                    "native recovery did not enter the transaction"
                )
                time.sleep(0.01)
            # Reserve time for the original recovery budget after release.
            assert time.monotonic() < deadline
            time.sleep(0.5)
            assert not recovery.done(), "native recovery finished while the recovery lock was held"
        answer = recovery.result(timeout=10)
    # With the same file lock now released the actual native transaction advances.
    # No launch command was supplied, so it must fail without starting a daemon.
    assert answer == {
        "error": "Guard daemon launch configuration is invalid.",
        "kind": "runtime",
        "code": "daemon_launch_config_invalid",
    }


def test_managed_daemon_launch_disables_idle_shutdown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(daemon_manager_module, "_guard_home_is_ephemeral", lambda _home: False)

    child_env = daemon_manager_module._daemon_launcher_env(
        home_dir=tmp_path,
        guard_home=tmp_path / "guard-home",
    )

    assert child_env["GUARD_DAEMON_IDLE_TIMEOUT_SECONDS"] == "0"


@pytest.mark.parametrize(
    ("mode", "forwarded"),
    [("force", True), ("shadow", False), ("auto", False), ("off", False)],
)
def test_daemon_launch_forwards_only_a_pinned_native_runtime_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    forwarded: bool,
) -> None:
    runtime = tmp_path / "hol-guard-runtime"
    monkeypatch.setenv("HOL_GUARD_NATIVE", mode)
    monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", str(runtime))

    child_env = daemon_manager_module._daemon_launcher_env(home_dir=tmp_path)

    if forwarded:
        assert child_env["HOL_GUARD_NATIVE"] == mode
        assert child_env["HOL_GUARD_NATIVE_BINARY"] == str(runtime)
    else:
        assert "HOL_GUARD_NATIVE" not in child_env
        assert "HOL_GUARD_NATIVE_BINARY" not in child_env


def test_daemon_launch_drops_a_relative_native_runtime_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
    monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", "relative/hol-guard-runtime")

    child_env = daemon_manager_module._daemon_launcher_env(home_dir=tmp_path)

    assert "HOL_GUARD_NATIVE_BINARY" not in child_env


def test_daemon_launch_forwards_only_an_absolute_source_compiler_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Startup asks the compiler whether a release bundle is installed, so a
    # source checkout's daemon must see the compiler its caller named.
    compiler = tmp_path / "guard-command-source"
    monkeypatch.setenv("HOL_GUARD_NATIVE_SOURCE_COMPILER", str(compiler))
    monkeypatch.setenv("HOL_GUARD_NATIVE_TEST_SOURCE_COMPILER", "relative/guard-command-source")

    child_env = daemon_manager_module._daemon_launcher_env(home_dir=tmp_path)

    assert child_env["HOL_GUARD_NATIVE_SOURCE_COMPILER"] == str(compiler)
    assert "HOL_GUARD_NATIVE_TEST_SOURCE_COMPILER" not in child_env


def test_ephemeral_daemon_launch_retains_server_idle_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(daemon_manager_module, "_guard_home_is_ephemeral", lambda _home: True)

    child_env = daemon_manager_module._daemon_launcher_env(
        home_dir=tmp_path,
        guard_home=tmp_path / "guard-home",
    )

    assert "GUARD_DAEMON_IDLE_TIMEOUT_SECONDS" not in child_env


@pytest.mark.parametrize("op", ["ensure", "recover", "schedule_ensure", "schedule_recovery"])
@pytest.mark.parametrize("modern", [True, False])
def test_daemon_manager_sends_the_selected_runtime_one_launch_request(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    op: str,
    modern: bool,
) -> None:
    guard_home = tmp_path / "guard-home"
    runtime_path = tmp_path / "runtime"
    features = ("daemon-manage-v1", LAUNCHER_ENV_FEATURE) if modern else ("daemon-manage-v1",)
    monkeypatch.setenv("PATH", "example-tools")
    monkeypatch.setenv("PYTHONPATH", "untrusted-imports")
    monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
    monkeypatch.setattr(daemon_manager_module, "_implicit_daemon_guard_home", lambda: guard_home)
    monkeypatch.setattr(daemon_manager_module, "_guard_home_is_ephemeral", lambda _home: False)
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        lambda **_: SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=runtime_path),
            capabilities=SimpleNamespace(features=features),
        ),
    )
    requests: list[dict[str, object]] = []

    def run(path: Path, argv: tuple[str, ...], *, input_text: str, **options: object) -> str:
        assert path == runtime_path
        assert argv == ("daemon-manage", "--stdin")
        assert options["allow_windows_breakaway"] is True
        assert options["windows_kill_on_job_close"] is False
        requests.append(json.loads(input_text))
        return '{"url":"http://127.0.0.1:5474"}'

    monkeypatch.setattr(native_runtime, "_run_native_process", run)
    assert daemon_manager_module._daemon_manage(
        op,
        guard_home,
        allow_windows_breakaway=True,
        extra={"launch": {}, "home_dir": str(tmp_path.resolve()), "allow_windows_job_breakaway": True},
    ) == {"url": "http://127.0.0.1:5474"}
    (request,) = requests
    assert request["op"] == op
    assert request["allow_windows_job_breakaway"] is True
    assert request["home_dir"] == str(tmp_path.resolve())
    if modern:
        launch = request["launcher_environment"]
        assert isinstance(launch, dict)
        assert launch["idle_guard_home"] == str(guard_home)
        assert launch["native_mode"] == "force"
        inherited = launch["inherited"]
        assert inherited["PATH"] == "example-tools"
        assert "PYTHONPATH" not in inherited
        assert "launcher_env" not in request
        assert "worker_env" not in request
    else:
        assert "launcher_environment" not in request
        environment = request["launcher_env"]
        assert isinstance(environment, dict)
        assert environment["HOME"] == str(tmp_path.resolve())
        assert environment["GUARD_DAEMON_IDLE_TIMEOUT_SECONDS"] == "0"
        assert "PYTHONPATH" not in environment
        if op.startswith("schedule_"):
            assert request["worker_env"] == environment
