"""Codebases wheel inspection must stop residents before fixture cleanup."""

from pathlib import Path
from runpy import run_path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import config, native_resident_client, native_runtime

_FIXTURE = run_path(str(Path(__file__).resolve().parents[1] / "scripts/ci/check_installed_codebases_list.py"))[
    "_fixture"
]


@pytest.mark.parametrize("retirement", [(True,), (False, True), (False, False, False)])
def test_fixture_retires_resident_before_removing_state(monkeypatch, tmp_path, retirement):
    root = (tmp_path / "fixture").resolve()
    root.mkdir()
    home = root / "guard-home"
    state = home / "native-runtime"
    state.mkdir(parents=True)
    executable = tmp_path / "runtime"
    calls = []
    delays = []
    monkeypatch.setattr("tempfile.mkdtemp", lambda **_: str(root))
    monkeypatch.setattr("time.sleep", delays.append)
    monkeypatch.setattr(config, "resolve_guard_home", lambda: root / "default")
    monkeypatch.setattr(native_runtime, "_isolated_environment", lambda: {"HOME": str(root)})
    monkeypatch.setattr(native_resident_client, "close_native_resident_clients", lambda _: True)

    def retire(*, executable, guard_home, environment, timeout_seconds):
        assert state.is_dir()
        assert guard_home == home
        assert environment == {"HOME": str(root)}
        assert executable.name == "runtime"
        calls.append((guard_home, timeout_seconds))
        return retirement[len(calls) - 1]

    monkeypatch.setattr(native_resident_client, "retire_native_resident_for_update", retire)

    def run():
        with _FIXTURE(executable) as (fixture_root, fixture_home):
            assert fixture_root == root and fixture_home == home
            assert Path.home().resolve() == root.resolve()

    if retirement[-1]:
        run()
        assert not root.exists()
    else:
        with pytest.raises(RuntimeError, match="resident did not retire"):
            run()
        assert state.is_dir()
    assert calls == [(home, 6.0)] * len(retirement)
    assert delays == [0.5] * (len(retirement) - 1)


def test_fixture_never_stops_a_resident_outside_the_temporary_root(monkeypatch, tmp_path):
    root = (tmp_path / "fixture").resolve()
    root.mkdir()
    outside = (tmp_path / "unrelated").resolve()
    outside.mkdir()
    monkeypatch.setattr("tempfile.mkdtemp", lambda **_: str(root))
    monkeypatch.setattr(config, "resolve_guard_home", lambda: outside)
    monkeypatch.setattr(native_runtime, "_isolated_environment", lambda: {})

    def close(home):
        assert home.is_relative_to(root)
        return True

    monkeypatch.setattr(native_resident_client, "close_native_resident_clients", close)
    with pytest.raises(RuntimeError, match="invalid fixture state"), _FIXTURE(tmp_path / "runtime"):
        pass
    assert outside.is_dir() and root.is_dir()


def test_fixture_failure_reports_only_bounded_native_stop_result(monkeypatch, tmp_path):
    root = (tmp_path / "fixture").resolve()
    home = root / "guard-home"
    state = home / "native-runtime"
    generation = state / "resident-v3-synthetic" / "generation-1.json"
    generation.parent.mkdir(parents=True)
    generation.write_text("{}")
    executable = tmp_path / "runtime"
    monkeypatch.setattr("tempfile.mkdtemp", lambda **_: str(root))
    monkeypatch.setattr("time.sleep", lambda _: None)
    monkeypatch.setattr(config, "resolve_guard_home", lambda: root / "default")
    monkeypatch.setattr(native_runtime, "_isolated_environment", lambda: {"HOME": str(root)})
    monkeypatch.setattr(native_resident_client, "close_native_resident_clients", lambda _: True)
    calls = []

    def launch(command, **kwargs):
        calls.append(command)
        assert command == (str(executable), "resident-stop", "--state-dir", str(state), "--retire-clients")
        return SimpleNamespace(
            returncode=2,
            timed_out=False,
            containment_failed=False,
            capture_incomplete=False,
            output_limit_exceeded=False,
            stderr="native_resident_client_retirement_failed",
        )

    def retire(**kwargs):
        assert kwargs["environment"] == {"HOME": str(root)}
        native_resident_client.run_isolated_hook_process(
            (str(executable), "resident-stop", "--state-dir", str(state), "--retire-clients"),
            environment=kwargs["environment"],
        )
        return False

    monkeypatch.setattr(native_resident_client, "run_isolated_hook_process", launch)
    monkeypatch.setattr(native_resident_client, "retire_native_resident_for_update", retire)
    with pytest.raises(RuntimeError, match="resident did not retire") as exc, _FIXTURE(executable):
        pass
    assert len(calls) == 3 and generation.exists()
    assert "codebases; 1->1 generations" in str(exc.value)
    assert str(exc.value).count("native_resident_client_retirement_failed") == 3
    assert str(root) not in str(exc.value)
    assert native_resident_client.run_isolated_hook_process is launch
    detail = _FIXTURE.__wrapped__.__globals__["_stop_diagnostics"](
        SimpleNamespace(
            returncode=None,
            timed_out=True,
            containment_failed=True,
            capture_incomplete=True,
            output_limit_exceeded=True,
            stderr="native_resident_synthetic-private-value",
        )
    )
    assert "code=unclassified" in detail and "containment_failed=True" in detail
    assert "synthetic-private-value" not in detail
