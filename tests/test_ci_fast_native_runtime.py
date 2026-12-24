"""The unoptimized pull-request runtime build reuses state safely and can recover."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.ci import fast_native_runtime as fast, source_ids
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


def test_the_apple_silicon_runtime_lands_where_a_host_build_leaves_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = "aarch64-apple-darwin"
    built = tmp_path / "rust/target" / target / "release/hol-guard-runtime"
    built.parent.mkdir(parents=True)
    built.write_bytes(b"program")
    for profile in (built.parent, tmp_path / fast.RELEASE):
        (profile / "deps").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    source = tmp_path / "source.rs"
    source.write_text("fn main() {}", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "source.rs"], check=True)
    calls = _record(monkeypatch, [fast.Outcome(101), fast.Outcome(0)])
    assert fast.build(tmp_path, {}, target=target) == 0
    assert (tmp_path / fast.RELEASE / "hol-guard-runtime").read_bytes() == b"program"
    # The ordinary build that follows a failed one compiles for the same target.
    assert all(command[command.index("--target") + 1] == target for command, _ in calls)
    assert calls[0][1]["CARGO_INCREMENTAL"] == "1"
    # It keeps neither the program's saved state nor the build tools'.
    assert not (built.parent / "deps").exists() and not (tmp_path / fast.RELEASE / "deps").exists()


def test_a_failed_target_build_publishes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _record(monkeypatch, [fast.Outcome(101, rejected=True)])
    assert fast.build(tmp_path, {}, target="aarch64-apple-darwin") == 101
    assert not (tmp_path / fast.RELEASE).exists()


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
    assert fast.build(tmp_path, {}) == 1
    assert len(calls) == 1
    assert not any((release / name).exists() for name in STATE_DIRECTORIES)


@pytest.mark.skipif(os.name == "nt", reason="needs permission to make links on Windows")
def test_unknown_link_clears_saved_state_before_compiler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    release = _state(tmp_path)
    (tmp_path / "link").symlink_to(tmp_path / "source.rs")

    def run(*_args, **_kwargs):
        assert not any((release / name).exists() for name in STATE_DIRECTORIES)
        return fast.Outcome(0)

    monkeypatch.setattr(fast, "run", run)
    assert fast.build(tmp_path, {}) == 1
    with pytest.raises((OSError, source_ids.SourceIdentityError)):
        source_ids.read_record(release / source_ids.RECORD)


def test_changed_source_during_build_is_never_saved_as_reusable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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
