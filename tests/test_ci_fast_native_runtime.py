"""The unoptimized pull-request runtime build reuses state safely and can recover."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import IO

import pytest

from scripts.ci import darwin_cross
from scripts.ci import fast_native_runtime as fast
from scripts.ci.compiler_state import STATE_DIRECTORIES

ROOT = Path(__file__).resolve().parents[1]


def _state(root: Path) -> Path:
    release = root / fast.RELEASE
    for name in STATE_DIRECTORIES:
        (release / name).mkdir(parents=True)
    # The build compares the files of a checkout with those main built from.
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return release


def _record(monkeypatch: pytest.MonkeyPatch, results: list[fast.Outcome]) -> list[tuple[list[str], dict[str, str]]]:
    calls: list[tuple[list[str], dict[str, str]]] = []

    def run(command: list[str], _root: Path, environment: dict[str, str], _stdout: object = None) -> fast.Outcome:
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
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": fast.CODEGEN_UNITS,
        "CARGO_PROFILE_RELEASE_LTO": "off",
    }
    assert base == {"PATH": "/bin", "RUSTC_WRAPPER": "sccache"}


def test_the_compiler_never_has_to_merge_units() -> None:
    # Merging starts above the limit and moves code between units whenever a
    # module is added. A crate has at most two units for each of its modules.
    crates = [path for path in (ROOT / "rust/crates").iterdir() if path.is_dir()]
    largest = max(sum(1 for _ in crate.rglob("*.rs")) for crate in crates)
    assert largest > 1000
    assert int(fast.CODEGEN_UNITS) > 10 * largest


def _darwin_checkout(root: Path) -> tuple[Path, Path]:
    built = root / "rust/target" / darwin_cross.TARGET / "release"
    (built / "deps").mkdir(parents=True)
    (built / "hol-guard-runtime").write_bytes(b"runtime parts")
    tests = root / "relay-tests"
    tests.write_bytes(b"test parts")
    (root / fast.RELEASE / "deps").mkdir(parents=True)
    return built, tests


@pytest.mark.parametrize("fast_build_fails", [False, True])
def test_the_mac_runtime_and_its_mark_tests_are_left_for_a_mac_to_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fast_build_fails: bool
) -> None:
    built, tests = _darwin_checkout(tmp_path)
    calls: list[tuple[list[str], dict[str, str]]] = []

    def run(
        command: list[str], _root: Path, environment: dict[str, str], stdout: IO[str] | None = None
    ) -> fast.Outcome:
        calls.append((command, dict(environment)))
        if stdout is not None:
            stdout.write('note\n{"reason": "compiler-artifact", "executable": null}\n')
            stdout.write(json.dumps({"reason": "compiler-artifact", "executable": str(tests)}) + "\n")
        return fast.Outcome(101 if fast_build_fails and len(calls) == 1 else 0)

    monkeypatch.setattr(fast, "run", run)
    assert fast.build(tmp_path, {}, darwin=True) == 0
    release = tmp_path / fast.RELEASE
    assert (release / fast.RUNTIME_BUNDLE).read_bytes() == b"runtime parts"
    assert (release / fast.MARK_TESTS_BUNDLE).read_bytes() == b"test parts"
    # A file of this name would pass for a finished program.
    assert not (release / "hol-guard-runtime").exists()
    assert [command[1] for command, _ in calls] == ["build"] * (1 + fast_build_fails) + ["test"]
    for command, environment in calls:
        assert command[command.index("--target") + 1] == darwin_cross.TARGET
        assert environment["CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER"].endswith("/darwin-tools/linker")
    assert calls[0][1]["CARGO_INCREMENTAL"] == "1"
    # The tests reuse what the build that worked compiled. An ordinary build
    # starts without the runtime's saved state and without the build tools'.
    assert calls[-1][1] == calls[-2][1]
    assert ("CARGO_INCREMENTAL" in calls[-1][1]) is not fast_build_fails
    for profile in (built, release) if fast_build_fails else ():
        assert not (profile / "deps").exists()


@pytest.mark.parametrize("results", [[fast.Outcome(101, rejected=True)], [fast.Outcome(0), fast.Outcome(101)]])
def test_a_failed_mac_build_leaves_nothing_to_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, results: list[fast.Outcome]
) -> None:
    _darwin_checkout(tmp_path)
    _record(monkeypatch, results)
    assert fast.build(tmp_path, {}, darwin=True) == 101
    assert not list((tmp_path / fast.RELEASE).glob("*.bundle"))


def test_a_failed_fast_build_starts_over_without_the_saved_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = _state(tmp_path)
    calls = _record(monkeypatch, [fast.Outcome(101), fast.Outcome(0)])
    assert fast.build(tmp_path, {"PATH": "/bin"}) == 0
    assert [environment.get("CARGO_INCREMENTAL") for _, environment in calls] == ["1", None]
    assert not any((release / name).exists() for name in STATE_DIRECTORIES)


def test_a_state_is_not_used_when_the_files_cannot_be_compared(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    release = _state(tmp_path)
    shutil.rmtree(tmp_path / ".git")
    calls = _record(monkeypatch, [fast.Outcome(0)])
    assert fast.build(tmp_path, {}) == 0
    assert len(calls) == 1
    assert not any((release / name).exists() for name in STATE_DIRECTORIES)


@pytest.mark.parametrize("result", [fast.Outcome(0), fast.Outcome(101, rejected=True)])
def test_success_and_rejected_source_are_final(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, result: fast.Outcome
) -> None:
    release = _state(tmp_path)
    calls = _record(monkeypatch, [result])
    assert fast.build(tmp_path, {}) == result.code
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
    assert fast.run([sys.executable, "-c", script], tmp_path, os.environ) == fast.Outcome(101, rejected)


LOST = "error: failed to create dependency graph at `x/dep-graph.part.bin`: No such file or directory (os error 2)"


def test_a_lost_compiler_session_keeps_the_state_for_one_more_try(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = f"import sys; sys.stderr.write({LOST + chr(10)!r}); sys.exit(101)"
    lost = fast.run([sys.executable, "-c", script], tmp_path, os.environ)
    assert lost == fast.Outcome(101, lost_session=True)
    release = _state(tmp_path)
    calls = _record(monkeypatch, [lost, fast.Outcome(0)])
    assert fast.build(tmp_path, {}) == 0
    assert [environment.get("CARGO_INCREMENTAL") for _, environment in calls] == ["1", "1"]
    assert (release / "incremental").is_dir()


def test_a_second_lost_session_ends_in_the_ordinary_build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    release = _state(tmp_path)
    lost = fast.Outcome(101, lost_session=True)
    calls = _record(monkeypatch, [lost, lost, fast.Outcome(0)])
    assert fast.build(tmp_path, {}) == 0
    assert [environment.get("CARGO_INCREMENTAL") for _, environment in calls] == ["1", "1", None]
    assert not (release / "incremental").exists()


def test_a_retry_replaces_the_messages_of_the_first_try(tmp_path: Path) -> None:
    script = f"""import pathlib, sys
first = not pathlib.Path("tried").exists()
pathlib.Path("tried").touch()
print("first try, longer" if first else "second")
if first:
    sys.exit({LOST!r})
"""
    with (tmp_path / "messages").open("w+", encoding="utf-8") as messages:
        outcome = fast.build_from_state([sys.executable, "-c", script], tmp_path, os.environ, messages)
        messages.seek(0)
        assert (outcome.code, messages.read().strip()) == (0, "second")
