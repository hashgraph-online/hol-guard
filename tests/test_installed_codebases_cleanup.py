"""Codebases wheel inspection must stop residents before fixture cleanup."""

from pathlib import Path
from runpy import run_path

import pytest

from codex_plugin_scanner.guard import config, native_resident_client, native_runtime

_FIXTURE = run_path(str(Path(__file__).resolve().parents[1] / "scripts/ci/check_installed_codebases_list.py"))[
    "_fixture"
]


@pytest.mark.parametrize("stopped", [True, False])
def test_fixture_retires_resident_before_removing_state(monkeypatch, tmp_path, stopped):
    root = (tmp_path / "fixture").resolve()
    root.mkdir()
    home = root / "guard-home"
    state = home / "native-runtime"
    state.mkdir(parents=True)
    executable = tmp_path / "runtime"
    calls = []
    monkeypatch.setattr("tempfile.mkdtemp", lambda **_: str(root))
    monkeypatch.setattr(config, "resolve_guard_home", lambda: root / "default")
    monkeypatch.setattr(native_runtime, "_isolated_environment", lambda: {"HOME": str(root)})
    monkeypatch.setattr(native_resident_client, "close_native_resident_clients", lambda _: True)

    def retire(*, executable, guard_home, environment):
        assert state.is_dir()
        assert guard_home == home
        assert environment == {"HOME": str(root)}
        assert executable.name == "runtime"
        calls.append(guard_home)
        return stopped

    monkeypatch.setattr(native_resident_client, "retire_native_resident_for_update", retire)

    def run():
        with _FIXTURE(executable) as (fixture_root, fixture_home):
            assert fixture_root == root and fixture_home == home
            assert Path.home().resolve() == root.resolve()

    if stopped:
        run()
        assert not root.exists()
    else:
        with pytest.raises(RuntimeError, match="resident did not retire"):
            run()
        assert state.is_dir()
    assert calls == [home]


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
