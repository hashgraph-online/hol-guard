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

from scripts.ci import darwin_cross, source_ids
from scripts.ci import fast_native_runtime as fast
from scripts.ci.compiler_state import STATE_DIRECTORIES

ROOT = Path(__file__).resolve().parents[1]


def _state(root: Path) -> Path:
    release = root / fast.RELEASE
    for name in STATE_DIRECTORIES:
        (release / name).mkdir(parents=True)
    # The build compares the files of a checkout with those main built from.
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    source = root / "source.rs"
    source.write_text("fn main() {}", encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "source.rs"], check=True)
    source_ids.record(root, release)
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
    _state(root)
    source_ids.record(root, built)
    return built, tests


def _test_programs(program: Path) -> str:
    """What Cargo reports for the tests of every crate that needs a Mac."""
    names = [crate.replace("-", "_") for crate in fast.MAC_TEST_BUNDLES]
    built = [{"reason": "compiler-artifact", "target": {"name": name}, "executable": str(program)} for name in names]
    return "".join(json.dumps(message) + "\n" for message in built)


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
            stdout.write(_test_programs(tests))
        return fast.Outcome(101 if fast_build_fails and len(calls) == 1 else 0)

    monkeypatch.setattr(fast, "run", run)
    assert fast.build(tmp_path, {}, darwin=True) == 0
    release = tmp_path / fast.RELEASE
    assert (release / fast.RUNTIME_BUNDLE).read_bytes() == b"runtime parts"
    for bundle in fast.MAC_TEST_BUNDLES.values():
        assert (release / bundle).read_bytes() == b"test parts"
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
    for profile in (built, release):
        assert source_ids.read_record(profile / source_ids.RECORD)["reusable"] is True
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


def test_source_change_during_mark_compile_rejects_both_darwin_bundles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    built, tests = _darwin_checkout(tmp_path)
    release = tmp_path / fast.RELEASE

    def run(_command, _root, _environment, stdout=None):
        if stdout is not None:
            (tmp_path / "source.rs").write_text("fn main() { panic!() }", encoding="utf-8")
            stdout.write(_test_programs(tests))
        return fast.Outcome(0)

    monkeypatch.setattr(fast, "run", run)
    assert fast.build(tmp_path, {}, darwin=True) == 1
    assert not (release / fast.RUNTIME_BUNDLE).exists()
    assert not any((release / bundle).exists() for bundle in fast.MAC_TEST_BUNDLES.values())
    for profile in (built, release):
        assert not (profile / fast.RUNTIME).exists()
        assert not any((profile / name).exists() for name in STATE_DIRECTORIES)
        with pytest.raises((OSError, source_ids.SourceIdentityError)):
            source_ids.read_record(profile / source_ids.RECORD)


def test_a_failed_fast_build_starts_over_without_the_saved_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = _state(tmp_path)
    calls = _record(monkeypatch, [fast.Outcome(101), fast.Outcome(0)])
    assert fast.build(tmp_path, {"PATH": "/bin"}) == 0
    assert [environment.get("CARGO_INCREMENTAL") for _, environment in calls] == ["1", None]
    assert not any((release / name).exists() for name in STATE_DIRECTORIES)


@pytest.mark.parametrize("enclosing_checkout", [False, True])
def test_a_state_is_not_used_when_the_files_cannot_be_compared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, enclosing_checkout: bool
) -> None:
    if enclosing_checkout:
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
        tmp_path = tmp_path / "nested"
    release = _state(tmp_path)
    shutil.rmtree(tmp_path / ".git")
    calls = _record(monkeypatch, [])
    assert fast.build(tmp_path, {}) == 1
    assert not calls
    assert not any((release / name).exists() for name in STATE_DIRECTORIES)


def test_a_linked_worktree_keeps_its_own_source_identity(tmp_path: Path) -> None:
    checkout = tmp_path / "checkout"
    _state(checkout)
    subprocess.run(
        [
            "git",
            "-C",
            str(checkout),
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "Fixture",
        ],
        check=True,
    )
    linked = tmp_path / "linked"
    subprocess.run(["git", "-C", str(checkout), "worktree", "add", "--detach", str(linked)], check=True)
    assert source_ids.capture(linked) is not None
    assert source_ids.file_ids(linked)["source.rs"] == source_ids.file_ids(checkout)["source.rs"]


@pytest.mark.skipif(os.name == "nt", reason="needs permission to make links on Windows")
def test_unknown_link_clears_saved_state_before_compiler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    release = _state(tmp_path)
    (tmp_path / "link").symlink_to(tmp_path / "source.rs")

    output = release / "hol-guard-runtime"
    output.write_bytes(b"unproven")
    monkeypatch.setattr(fast, "run", lambda *_args, **_kwargs: pytest.fail("no source identity; must not compile"))
    assert fast.build(tmp_path, {}) == 1
    assert not any((release / name).exists() for name in STATE_DIRECTORIES)
    assert not output.exists()
    with pytest.raises((OSError, source_ids.SourceIdentityError)):
        source_ids.read_record(release / source_ids.RECORD)


@pytest.mark.parametrize("fail_on", ["state", "output"])
def test_unproven_darwin_outputs_are_removed_before_state_cleanup(
    fail_on: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profiles = [tmp_path / fast.RELEASE, tmp_path / fast.TARGET_DIRECTORY / darwin_cross.TARGET / "release"]
    outputs = []
    for profile in profiles:
        profile.mkdir(parents=True)
        for name in (fast.RUNTIME, fast.RUNTIME_BUNDLE, *fast.MAC_TEST_BUNDLES.values()):
            for suffix in ("", ".exe" if name == fast.RUNTIME else ".zst"):
                output = profile / (name + suffix)
                output.write_bytes(b"unproven")
                outputs.append(output)
    removed_state = []

    def fail_state(profile: Path) -> None:
        removed_state.append(profile)
        assert not any(output.exists() for output in outputs)
        raise OSError("state cleanup failed")

    unlink = Path.unlink

    def fail_output(path: Path, *args, **kwargs):
        if path == outputs[0]:
            raise OSError("output cleanup failed")
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(fast, "remove_state", fail_state)
    if fail_on == "output":
        monkeypatch.setattr(Path, "unlink", fail_output)
    with pytest.raises(OSError, match=f"{fail_on} cleanup failed"):
        fast._reject_unproven_outputs(tmp_path, profiles, False, True)
    if fail_on == "output":
        assert outputs[0].exists()
        assert not any(output.exists() for output in outputs[1:])
        assert not removed_state
    else:
        assert not any(output.exists() for output in outputs)
        assert removed_state == [profiles[0]]


@pytest.mark.skipif(os.name == "nt", reason="needs permission to make links on Windows")
def test_unproven_outputs_refuse_unvalidated_profile_ancestry(tmp_path: Path) -> None:
    first = tmp_path / fast.RELEASE
    first.mkdir(parents=True)
    (first / fast.RUNTIME).write_bytes(b"keep")
    second = tmp_path / fast.TARGET_DIRECTORY / darwin_cross.TARGET / "release"
    second.parent.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / fast.RUNTIME).write_bytes(b"outside")
    second.symlink_to(outside, target_is_directory=True)
    with pytest.raises(source_ids.SourceIdentityError, match="profile identity changed"):
        fast._reject_unproven_outputs(tmp_path, [first, second], False, True)
    assert (first / fast.RUNTIME).read_bytes() == b"keep"
    assert (outside / fast.RUNTIME).read_bytes() == b"outside"


@pytest.mark.parametrize("when", ["initial", "fallback"])
@pytest.mark.parametrize("unlink_fails", [False, True])
def test_failed_retry_cleanup_removes_outputs_and_preserves_the_first_error(
    when: str, unlink_fails: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = _state(tmp_path)
    primary, companion = (release / (fast.RUNTIME + suffix) for suffix in ("", ".exe"))
    for output in (primary, companion):
        output.write_bytes(b"unproven")
    before = {"source.rs": "file 420 " + "a" * 64}
    monkeypatch.setattr(fast, "capture", lambda _root: None if when == "initial" else before)
    monkeypatch.setattr(fast, "date_sources", lambda *_args, **_kwargs: 0)
    builds = []

    def run(*_args, **_kwargs):
        builds.append("build")
        return fast.Outcome(101)

    cleanup = OSError("state cleanup failed")
    attempts = []

    def fail_state(profile: Path) -> None:
        attempts.append(profile)
        raise cleanup

    unlink = Path.unlink

    def fail_output(path: Path, *args, **kwargs):
        if unlink_fails and path == primary:
            raise OSError("output cleanup failed")
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(fast, "run", run)
    monkeypatch.setattr(fast, "remove_state", fail_state)
    monkeypatch.setattr(Path, "unlink", fail_output)
    with pytest.raises(OSError, match="state cleanup failed") as failure:
        fast.build(tmp_path, {})
    assert failure.value is cleanup
    assert attempts == [release]
    assert builds == (["build"] if when == "fallback" else [])
    assert not companion.exists()
    assert primary.exists() is unlink_fails
    if unlink_fails:
        assert str(failure.value.__cause__) == "output cleanup failed"


@pytest.mark.skipif(os.name == "nt", reason="needs permission to make links on Windows")
def test_failed_retry_cleanup_retains_first_error_on_profile_symlink_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = tmp_path / fast.RELEASE
    first.mkdir(parents=True)
    output = first / fast.RUNTIME
    output.write_bytes(b"keep")
    second = tmp_path / fast.TARGET_DIRECTORY / darwin_cross.TARGET / "release"
    second.parent.mkdir()
    second.symlink_to(second, target_is_directory=True)
    original = ValueError("state cleanup ancestry refused")
    attempts = []

    def fail_state(profile: Path) -> None:
        attempts.append(profile)
        raise original

    monkeypatch.setattr(fast, "remove_state", fail_state)
    with pytest.raises(ValueError, match="state cleanup ancestry refused") as failure:
        fast._clear_for_retry(tmp_path, [first, second], False, True)
    assert failure.value is original
    assert isinstance(failure.value.__cause__, ValueError)
    assert attempts == [first]
    assert output.read_bytes() == b"keep"


def test_changed_source_during_build_is_never_saved_as_reusable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = _state(tmp_path)

    output = release / "hol-guard-runtime"
    unrelated = release / "unrelated-artifact"
    unrelated.write_bytes(b"keep")

    def run(*_args, **_kwargs):
        (tmp_path / "source.rs").write_text("fn main() { panic!() }", encoding="utf-8")
        output.write_bytes(b"must not be consumed")
        return fast.Outcome(0)

    monkeypatch.setattr(fast, "run", run)
    assert fast.build(tmp_path, {}) == 1
    assert not output.exists()
    assert unrelated.read_bytes() == b"keep"
    with pytest.raises((OSError, source_ids.SourceIdentityError)):
        source_ids.read_record(release / source_ids.RECORD)


@pytest.mark.skipif(not source_ids.dating_supported(), reason="requires descriptor-bound source dating")
def test_changed_source_after_dating_clears_saved_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    release = _state(tmp_path)
    date_sources = fast.date_sources

    def mutate_after_dating(*args, **kwargs):
        result = date_sources(*args, **kwargs)
        path = tmp_path / "source.rs"
        path.write_text("fn main() { panic!() }", encoding="utf-8")
        os.utime(path, (source_ids.UNCHANGED, source_ids.UNCHANGED))
        return result

    def run(*_args, **_kwargs):
        assert not any((release / name).exists() for name in STATE_DIRECTORIES)
        return fast.Outcome(0)

    monkeypatch.setattr(fast, "date_sources", mutate_after_dating)
    monkeypatch.setattr(fast, "run", run)
    assert fast.build(tmp_path, {}) == 0


def test_unavailable_descriptor_preserves_exact_binary_cache_not_dated_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = _state(tmp_path)
    exact_binary = release / "hol-guard-runtime"
    exact_binary.write_bytes(b"program")
    dependency_download = tmp_path / "rust/target/download"
    dependency_download.write_bytes(b"dependency")
    monkeypatch.setattr(source_ids, "dating_supported", lambda: False)

    def run(*_args, **_kwargs):
        assert not any((release / name).exists() for name in STATE_DIRECTORIES)
        assert exact_binary.read_bytes() == b"program"
        assert dependency_download.read_bytes() == b"dependency"
        return fast.Outcome(0)

    monkeypatch.setattr(fast, "run", run)
    assert fast.build(tmp_path, {}) == 0


@pytest.mark.parametrize("result", [fast.Outcome(0), fast.Outcome(101, rejected=True)])
def test_success_and_rejected_source_are_final(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, result: fast.Outcome
) -> None:
    release = _state(tmp_path)
    calls = _record(monkeypatch, [result])
    assert fast.build(tmp_path, {}) == result.code
    assert len(calls) == 1
    assert (release / "deps").is_dir() == source_ids.dating_supported()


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
    assert (release / "incremental").is_dir() == source_ids.dating_supported()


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
