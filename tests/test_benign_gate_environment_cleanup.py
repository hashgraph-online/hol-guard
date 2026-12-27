"""Gate fixture teardown must also run when no test body could start."""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from tests import test_guard_benign_false_positive_gate as gate


@pytest.mark.parametrize("failure", ["missing_runtime", "worker_start", "worker_close"])
def test_gate_fixture_restores_outer_environment_after_failure(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    root = tmp_path_factory.mktemp("outer-gate")
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(root / ".gitconfig"))
    monkeypatch.setenv("HOL_GUARD_NATIVE", "auto")
    if failure == "missing_runtime":
        monkeypatch.delenv("HOL_GUARD_NATIVE_BINARY", raising=False)
    else:
        monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", str(root / "unused-fixture-runtime"))
    outer = dict(os.environ)
    events: list[str] = []

    def assert_outer_restored() -> None:
        # Never print unrelated runner environment values on assertion failure.
        if dict(os.environ) != outer:
            pytest.fail("gate fixture did not restore its outer environment")

    def build(inner):
        home = inner / "home"

        def cleanup() -> None:
            assert_outer_restored()
            events.append("fixture-cleanup")

        return SimpleNamespace(home=home, guard_home=inner / "guard", worktree=inner / "worktree", cleanup=cleanup)

    def start_worker(*, store, workspace):
        assert "GIT_CONFIG_GLOBAL" not in os.environ
        assert os.environ["HOME"] != outer["HOME"]
        assert os.environ["HOL_GUARD_NATIVE"] == "force"
        events.append("worker-start")
        if failure == "worker_start":
            raise RuntimeError("synthetic worker startup failure")

        def close() -> None:
            assert os.environ["HOME"] != outer["HOME"]
            events.append("worker-close")
            raise RuntimeError("synthetic worker close failure")

        return SimpleNamespace(close=close)

    monkeypatch.setattr(gate, "build_fixture", build)
    monkeypatch.setattr(gate, "claim_fixture_root", lambda _prefix: tmp_path_factory.mktemp("inner-gate"))
    monkeypatch.setattr(gate, "stop_processes_naming", lambda _root: None)
    monkeypatch.setattr(gate, "host_tool_path", lambda _home, path: path)
    monkeypatch.setattr(gate, "GuardStore", lambda path: path)
    monkeypatch.setattr(gate, "allow_ready_cli", lambda _store, _home: None)
    monkeypatch.setattr(gate, "HookWorker", start_worker)

    error = pytest.fail.Exception if failure == "missing_runtime" else RuntimeError
    match = "must name the compiled native runtime" if failure == "missing_runtime" else "synthetic worker"
    with pytest.raises(error, match=match), gate.isolated_gate_environment(tmp_path_factory):
        assert failure == "worker_close"
        events.append("body")
    assert_outer_restored()
    assert (
        events
        == {
            "missing_runtime": ["fixture-cleanup"],
            "worker_start": ["worker-start", "fixture-cleanup"],
            "worker_close": ["worker-start", "body", "worker-close", "fixture-cleanup"],
        }[failure]
    )
