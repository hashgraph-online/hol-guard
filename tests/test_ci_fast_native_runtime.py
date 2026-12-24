"""The unoptimized pull-request runtime build reuses state safely and can recover."""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from scripts.ci import fast_native_runtime as fast
from scripts.ci.prune_superseded_caches import cache_family
from tests.support.ci_workflow import composite_action_steps


def _state(root: Path) -> Path:
    release = root / fast.RELEASE
    for name in fast.STATE_DIRECTORIES:
        (release / name).mkdir(parents=True)
    return release


def _record(monkeypatch: pytest.MonkeyPatch, results: list[tuple[int, bool]]) -> list[tuple[list[str], dict[str, str]]]:
    calls: list[tuple[list[str], dict[str, str]]] = []

    def run(command: list[str], _root: Path, environment: dict[str, str]) -> tuple[int, bool]:
        calls.append((command, dict(environment)))
        return results[len(calls) - 1]

    monkeypatch.setattr(fast, "run", run)
    return calls


def test_only_the_two_large_crates_lose_optimization() -> None:
    command = fast.build_command()
    assert "--release" in command and "--locked" in command
    assert [value for value in command if "opt-level" in value] == [
        "profile.release.package.guard-command.opt-level=0",
        "profile.release.package.hol-guard-runtime.opt-level=0",
    ]


def test_the_fast_settings_apply_to_the_build_alone() -> None:
    base = {"PATH": "/bin", "RUSTC_WRAPPER": "sccache"}
    assert fast.build_environment(base) == {
        "PATH": "/bin",
        "CARGO_INCREMENTAL": "1",
        "RUSTC_BOOTSTRAP": "1",
        "RUSTFLAGS": "-Z threads=4",
    }
    assert base == {"PATH": "/bin", "RUSTC_WRAPPER": "sccache"}


def test_a_failed_fast_build_starts_over_without_the_saved_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = _state(tmp_path)
    calls = _record(monkeypatch, [(101, False), (0, False)])
    assert fast.build(tmp_path, {"PATH": "/bin"}) == 0
    assert [environment.get("CARGO_INCREMENTAL") for _, environment in calls] == ["1", None]
    assert not any((release / name).exists() for name in fast.STATE_DIRECTORIES)


@pytest.mark.parametrize("result", [(0, False), (101, True)])
def test_success_and_rejected_source_are_final(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, result: tuple[int, bool]
) -> None:
    release = _state(tmp_path)
    calls = _record(monkeypatch, [result])
    assert fast.build(tmp_path, {}) == result[0]
    assert len(calls) == 1
    assert (release / "deps").is_dir()


@pytest.mark.parametrize(
    ("stderr", "rejected"),
    [
        ("error[E0308]: mismatched types", True),
        ("error: expected `;`, found `}`\n --> crates/a/src/lib.rs:1:2", True),
        ("error: usage of an `unsafe` block\n  --> crates/a/src/lib.rs:3:5", True),
        ("error: linking with `cc` failed: exit status: 1\n  |", False),
        ("error: internal compiler error: unexpected panic\n --> crates/a/src/lib.rs:1:2", False),
        ("warning: unused\n --> crates/a/src/lib.rs:1:2\nerror: could not compile `a`", False),
    ],
)
def test_run_recognizes_a_source_error(tmp_path: Path, stderr: str, rejected: bool) -> None:
    script = f"import sys; sys.stderr.write({stderr + chr(10)!r}); sys.exit(101)"
    assert fast.run([sys.executable, "-c", script], tmp_path, os.environ) == (101, rejected)


def test_trim_keeps_dependencies_and_compiler_state(tmp_path: Path) -> None:
    release = _state(tmp_path)
    (release / "incremental" / "guard_command-1abc").mkdir()
    (release / "incremental" / "hol_guard_runtime-2def").mkdir()
    dropped = ("libguard_command-aa.rlib", "guard_command-aa.d", "hol_guard_runtime-bb.exe")
    kept = ("libserde-cc.rlib", "libguard_command_extra-dd.rlib")
    for name in (*dropped, *kept):
        (release / "deps" / name).touch()
    assert fast.trim(release) == len(dropped)
    assert {path.name for path in (release / "deps").iterdir()} == set(kept)
    assert len(list((release / "incremental").iterdir())) == 2


@pytest.mark.parametrize(("built", "has_state"), [("fast", True), ("ordinary", False), ("nothing", False)])
def test_trim_reports_whether_there_is_state_to_save(
    tmp_path: Path, monkeypatch, capsys, built: str, has_state: bool
) -> None:
    if built != "nothing":
        release = _state(tmp_path)
        if built == "fast":
            (release / "incremental/guard-1").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["fast_native_runtime.py", "trim"])
    assert fast.main() == 0
    assert capsys.readouterr().out == f"saved={str(has_state).lower()}\n"


def test_saved_states_share_a_window_and_older_ones_are_pruned() -> None:
    def key(hour: int) -> str:
        window = fast.period(datetime(2026, 12, 23, hour, tzinfo=timezone.utc))
        return f"fast-native-runtime-v1-Windows-X64-win25-{'a' * 64}-{window}"

    assert key(6) == key(11) != key(12)
    assert cache_family(key(6)) == cache_family(key(23)) == "fast-native-runtime-v1-Windows-X64-win25"
    steps = composite_action_steps("fast-native-runtime")
    restore = next(step for step in steps if step.get("id") == "state")
    save = next(step for step in steps if step.get("uses", "").startswith("actions/cache/save@"))
    assert restore["with"]["key"].startswith(
        "fast-native-${{ inputs.evaluators == 'true' && 'evaluators' || 'runtime' }}-v1-${{ runner.os }}-"
    )
    assert cache_family(key(6).replace("runtime", "evaluators")) == "fast-native-evaluators-v1-Windows-X64-win25"
    assert save["with"]["path"] == restore["with"]["path"]
    assert save["with"]["key"] == "${{ steps.state.outputs.cache-primary-key }}"
