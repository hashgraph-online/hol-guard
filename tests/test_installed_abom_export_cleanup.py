"""Lifecycle checks for the installed ABOM smoke fixture."""

from __future__ import annotations

import os
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import config, native_resident_client
from scripts.ci import check_installed_abom_export as probe


def test_cleanup_retires_only_known_fixture_homes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "fixture"
    root.mkdir()
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("USERPROFILE", str(root))
    monkeypatch.setenv("PRIVATE_FIXTURE", "not forwarded")
    default = root / ".hol-guard"
    monkeypatch.setattr(config, "resolve_guard_home", lambda: default)
    homes = {
        root / "guard",
        root / "aibom-small" / "aibom-guard",
        root / "aibom-large" / "aibom-guard",
        default,
    }
    active = homes - {default}
    for home in active:
        (home / "native-runtime").mkdir(parents=True)
    closed: list[Path] = []
    retired: list[Path] = []

    def close(home: Path) -> bool:
        closed.append(home)
        return True

    def retire(*, executable: Path, guard_home: Path, environment: dict[str, str]) -> bool:
        assert executable == tmp_path / "verified-runtime"
        assert environment["HOME"] == environment["USERPROFILE"] == str(root)
        assert "PRIVATE_FIXTURE" not in environment
        retired.append(guard_home)
        return True

    monkeypatch.setattr(native_resident_client, "close_native_resident_clients", close)
    monkeypatch.setattr(native_resident_client, "retire_native_resident_for_update", retire)
    probe._cleanup_fixture_residents(root, tmp_path / "verified-runtime")  # pyright: ignore[reportPrivateUsage]
    assert set(closed) == homes and set(retired) == active


def test_cleanup_rejects_unconfirmed_resident_stop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "fixture"
    (root / "guard" / "native-runtime").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("USERPROFILE", str(root))
    monkeypatch.setattr(config, "resolve_guard_home", lambda: root / ".hol-guard")
    monkeypatch.setattr(native_resident_client, "close_native_resident_clients", lambda _home: True)
    monkeypatch.setattr(native_resident_client, "retire_native_resident_for_update", lambda **_kwargs: False)
    with pytest.raises(RuntimeError, match="native teardown was not confirmed"):
        probe._cleanup_fixture_residents(root, tmp_path / "verified-runtime")  # pyright: ignore[reportPrivateUsage]


@pytest.mark.parametrize("home_variable", ["HOME", "USERPROFILE"])
def test_cleanup_requires_the_fixture_as_platform_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, home_variable: str
) -> None:
    root = tmp_path / "fixture"
    root.mkdir()
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("USERPROFILE", str(root))
    unrelated = tmp_path / "unrelated"
    monkeypatch.setenv(home_variable, str(unrelated))
    # Exercise both POSIX and Windows home selection on every test runner.
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: cls(os.environ[home_variable])))

    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("cleanup must not inspect or stop unrelated state")

    monkeypatch.setattr(config, "resolve_guard_home", unexpected)
    monkeypatch.setattr(native_resident_client, "close_native_resident_clients", unexpected)
    monkeypatch.setattr(native_resident_client, "retire_native_resident_for_update", unexpected)
    with pytest.raises(RuntimeError, match="requires its temporary HOME"):
        probe._cleanup_fixture_residents(root, tmp_path / "verified-runtime")  # pyright: ignore[reportPrivateUsage]


@pytest.mark.parametrize("cleanup_fails", [False, True])
def test_main_closes_fixture_before_removal_on_failed_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cleanup_fails: bool
) -> None:
    root = tmp_path / "fixture"
    root.mkdir()
    wheel = tmp_path / "wheel.whl"
    wheel.touch()
    monkeypatch.delenv("HOL_GUARD_NATIVE_BINARY", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "unrelated-home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "unrelated-profile"))
    monkeypatch.setattr(probe, "mkdtemp", lambda **_kwargs: str(root))
    monkeypatch.setattr(
        probe,
        "sys",
        SimpleNamespace(
            flags=SimpleNamespace(isolated=True), prefix="venv", base_prefix="base", argv=["probe", str(wheel)]
        ),
    )
    calls: list[str] = []

    def cleanup() -> None:
        assert root.is_dir() and os.environ["HOME"] == os.environ["USERPROFILE"] == str(root)
        assert Path.home().resolve() == root.resolve()
        calls.append("cleanup")
        if cleanup_fails:
            raise RuntimeError("fixture stop failed")

    def check(given_root: Path, given_wheel: Path, stack: ExitStack) -> None:
        assert given_root == root and given_wheel == wheel
        assert Path.home().resolve() == root.resolve()
        assert os.environ["HOME"] == os.environ["USERPROFILE"] == str(root)
        stack.callback(cleanup)
        raise AssertionError("fixture proof failed")

    monkeypatch.setattr(probe, "_check", check)
    if cleanup_fails:
        with pytest.raises(RuntimeError, match="fixture stop failed"):
            probe.main()
        assert root.exists()
    else:
        with pytest.raises(AssertionError, match="fixture proof failed"):
            probe.main()
        assert not root.exists()
    assert calls == ["cleanup"]
    assert os.environ["HOME"] == str(tmp_path / "unrelated-home")
    assert os.environ["USERPROFILE"] == str(tmp_path / "unrelated-profile")


def test_cleanup_reports_bounded_stop_failure_without_leaking_runtime_text(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "fixture"
    guard = root / "guard"
    state = guard / "native-runtime"
    generation = state / "resident-v3-synthetic" / "generation-1.json"
    generation.parent.mkdir(parents=True)
    generation.write_text("{}")
    executable = tmp_path / "verified-runtime"
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("USERPROFILE", str(root))
    monkeypatch.setenv("TMP", str(root))
    monkeypatch.setenv("PRIVATE_FIXTURE", "synthetic-private-value")
    monkeypatch.setattr(config, "resolve_guard_home", lambda: root / ".hol-guard")
    monkeypatch.setattr(native_resident_client, "close_native_resident_clients", lambda _home: True)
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
        assert kwargs["environment"]["TMP"] == str(root)
        assert "PRIVATE_FIXTURE" not in kwargs["environment"]
        native_resident_client.run_isolated_hook_process(
            (str(executable), "resident-stop", "--state-dir", str(state), "--retire-clients"),
            environment=kwargs["environment"],
        )
        return False

    monkeypatch.setattr(native_resident_client, "run_isolated_hook_process", launch)
    monkeypatch.setattr(native_resident_client, "retire_native_resident_for_update", retire)
    with pytest.raises(RuntimeError, match="abom: resident stop") as exc:
        probe._cleanup_fixture_residents(root, executable)
    assert len(calls) == 1
    assert "1->1 generations" in str(exc.value)
    assert "native_resident_client_retirement_failed" in str(exc.value)
    assert str(root) not in str(exc.value)
    assert generation.exists()
    assert native_resident_client.run_isolated_hook_process is launch
    result = SimpleNamespace(
        returncode=None,
        timed_out=True,
        containment_failed=True,
        capture_incomplete=True,
        output_limit_exceeded=False,
        stderr="native_resident_synthetic-private-value",
    )
    detail = probe._stop_diagnostics(result)
    assert "code=unclassified" in detail and "containment_failed=True" in detail
    assert "synthetic-private-value" not in detail
