"""Main carries a compiler state on only while it cannot hold two builds of a crate."""

from __future__ import annotations

import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from scripts.ci import compiler_state, source_ids
from scripts.ci.compiler_state_refresh import REFRESH, starting_run

ON = {REFRESH: "true"}


def _saved_by(run_number: int):
    def get(path: str) -> Mapping[str, Any]:
        assert path == "actions/runs/42"
        return {"run_number": run_number}

    return get


@pytest.mark.parametrize(
    ("saved", "current", "found"),
    [
        (31, 32, 42),
        (30, 39, 42),
        (39, 40, None),
        # Run 40 was replaced while it was queued, so run 41 starts over instead.
        (39, 41, None),
        (12, 41, None),
    ],
)
def test_each_lane_starts_over_once_in_ten_runs(saved: int, current: int, found: int | None) -> None:
    environment = {**ON, "GITHUB_RUN_NUMBER": str(current)}
    assert starting_run(42, _saved_by(saved), environment) == found


def test_a_pull_request_uses_the_newest_state_whatever_its_age() -> None:
    def unused(_path: str) -> Mapping[str, Any]:
        pytest.fail("a pull request needs no second lookup")

    assert starting_run(42, unused, {"GITHUB_RUN_NUMBER": "9000"}) == 42
    assert starting_run(None, unused, ON) is None


def _checkout(root: Path) -> Path:
    """Make a checkout with one crate, and return a stage that holds its saved state."""
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / "rust/crates/one/src").mkdir(parents=True)
    (root / "rust/Cargo.lock").write_text("lock 1\n")
    (root / "rust/crates/one/Cargo.toml").write_text("one = 1\n")
    (root / "rust/crates/one/src/lib.rs").write_text("// 1\n")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    unpacked = compiler_state.prepare_stage(root / "rust/target/release") / "unpacked"
    for name in compiler_state.STATE_DIRECTORIES:
        (unpacked / name).mkdir(parents=True)
    source_ids._write_record(unpacked, source_ids.file_ids(root))
    return unpacked


@pytest.mark.parametrize(
    ("changed", "refresh", "expected"),
    [
        (None, True, 0),
        ("rust/crates/one/src/lib.rs", True, 0),
        ("rust/Cargo.lock", True, compiler_state.PLACEMENT_UNTOUCHED),
        ("rust/crates/one/Cargo.toml", True, compiler_state.PLACEMENT_UNTOUCHED),
        ("rust/crates/two/Cargo.toml", True, compiler_state.PLACEMENT_UNTOUCHED),
        # A pull request saves nothing, and main's state holds one build of each crate.
        ("rust/Cargo.lock", False, 0),
    ],
)
def test_main_does_not_carry_a_state_across_a_change_of_dependencies(
    changed: str | None, refresh: bool, expected: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "checkout"
    monkeypatch.setattr(compiler_state, "ROOT", root)
    if refresh:
        monkeypatch.setenv(REFRESH, "true")
    else:
        monkeypatch.delenv(REFRESH, raising=False)
    unpacked = _checkout(root)
    if changed is not None:
        (root / changed).parent.mkdir(parents=True, exist_ok=True)
        (root / changed).write_text("2\n")
    profile = root / "rust/target/release"
    assert compiler_state.main(["place", "--directory", str(profile), "--unpacked", str(unpacked)]) == expected
    # A refused state leaves nothing behind for the build to start from.
    assert (profile / source_ids.RECORD).exists() is (expected == 0)


def test_a_removed_crate_starts_over(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "checkout"
    monkeypatch.setattr(compiler_state, "ROOT", root)
    monkeypatch.setenv(REFRESH, "true")
    unpacked = _checkout(root)
    (root / "rust/crates/one/Cargo.toml").unlink()
    arguments = ["place", "--directory", str(root / "rust/target/release"), "--unpacked", str(unpacked)]
    assert compiler_state.main(arguments) == compiler_state.PLACEMENT_UNTOUCHED
