"""The required lint job may start from main's saved state, never trust it."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from scripts.ci import clippy_state, compiler_state, source_ids
from scripts.ci.clippy_report import COMMAND, TOOLCHAIN
from scripts.ci.fast_native_runtime import Outcome
from tests.support.ci_workflow import composite_action_steps

ROOT = Path(__file__).resolve().parents[1]
REFUSED = {"reason": "compiler-message", "message": {"level": "error", "spans": [{"file_name": "source.rs"}]}}


def _checkout(root: Path) -> Path:
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / "source.rs").write_text("pub fn one() {}\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "source.rs"], check=True)
    profile = root / clippy_state.DEBUG
    for name in compiler_state.STATE_DIRECTORIES:
        (profile / name).mkdir(parents=True)
    source_ids.record(root, profile)
    return profile


def _lint(root: Path, monkeypatch: pytest.MonkeyPatch, *results: tuple[int, object]) -> tuple[int, list[bool]]:
    """Lint with a pretend Cargo; also return whether each run still had main's state."""
    pending = list(results)
    had_state: list[bool] = []

    def cargo(command, _root, environment, stdout):
        assert command == COMMAND
        assert environment["CARGO_INCREMENTAL"] == "1"
        profile = root / clippy_state.DEBUG
        had_state.append((profile / "incremental").is_dir())
        profile.mkdir(parents=True, exist_ok=True)
        code, message = pending.pop(0)
        stdout.write(json.dumps(message) + "\n")
        return Outcome(code)

    monkeypatch.setattr(clippy_state, "run", cargo)
    monkeypatch.setattr(clippy_state, "build_from_state", cargo)
    monkeypatch.chdir(root)
    code = clippy_state.main(["--report", "clippy-report/clippy.jsonl"])
    assert not pending
    return code, had_state


def _report(root: Path) -> object:
    return json.loads((root / "clippy-report/clippy.jsonl").read_text(encoding="utf-8"))


def _needs_dating() -> None:
    if not source_ids.dating_supported():
        pytest.skip("requires descriptor-bound source dating")


def test_a_refused_line_is_final(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _needs_dating()
    _checkout(tmp_path)
    assert _lint(tmp_path, monkeypatch, (101, REFUSED)) == (101, [True])
    assert _report(tmp_path) == REFUSED


def test_any_other_failure_lints_again_from_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _needs_dating()
    _checkout(tmp_path)
    finished = {"reason": "build-finished", "success": True}
    broken = {"reason": "build-finished", "success": False}
    assert _lint(tmp_path, monkeypatch, (101, broken), (0, finished)) == (0, [True, False])
    assert _report(tmp_path) == finished
    # A second failure is the job's result.
    assert _lint(tmp_path, monkeypatch, (101, broken), (101, broken))[0] == 101


def test_new_lint_settings_drop_the_saved_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _needs_dating()
    _checkout(tmp_path)
    (tmp_path / "clippy.toml").write_text("too-many-lines-threshold = 1\n", encoding="utf-8")
    assert _lint(tmp_path, monkeypatch, (0, {"reason": "build-finished"})) == (0, [False])


def test_a_state_without_its_record_is_dropped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    profile = _checkout(tmp_path)
    (profile / source_ids.RECORD).unlink()
    assert _lint(tmp_path, monkeypatch, (0, {"reason": "build-finished"})) == (0, [False])


def test_source_that_changes_during_the_run_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _needs_dating()
    profile = _checkout(tmp_path)

    def cargo(*_args: object) -> Outcome:
        (tmp_path / "source.rs").write_text("pub fn two() {}\n", encoding="utf-8")
        return Outcome(0)

    monkeypatch.setattr(clippy_state, "build_from_state", cargo)
    monkeypatch.chdir(tmp_path)
    assert clippy_state.main(["--report", "clippy-report/clippy.jsonl"]) == 1
    assert not (profile / source_ids.RECORD).exists()


def test_unreadable_source_means_linting_from_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    profile = _checkout(tmp_path)
    monkeypatch.setattr(clippy_state, "capture", lambda _root: None)
    assert _lint(tmp_path, monkeypatch, (0, {"reason": "build-finished"})) == (0, [False])
    with pytest.raises(source_ids.SourceIdentityError):
        source_ids.read_record(profile / source_ids.RECORD)


def test_a_restored_state_still_finds_a_new_problem(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run the real linter on two small crates, changing one of them."""
    _needs_dating()
    if (
        shutil.which("cargo") is None
        or subprocess.run(["cargo", "clippy", "--version"], capture_output=True).returncode
    ):
        pytest.skip("requires the Rust linter")
    rust = tmp_path / "rust"
    for name in ("first", "second"):
        (rust / name / "src").mkdir(parents=True)
        (rust / name / "Cargo.toml").write_text(
            f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8"
        )
        (rust / name / "src/lib.rs").write_text("pub fn one() -> u8 {\n    1\n}\n", encoding="utf-8")
    (rust / "Cargo.toml").write_text('[workspace]\nmembers = ["first", "second"]\nresolver = "2"\n', encoding="utf-8")
    subprocess.run(
        ["cargo", "generate-lockfile", "--offline", "--manifest-path", "rust/Cargo.toml"], cwd=tmp_path, check=True
    )
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "rust"], check=True)
    for name in ("CARGO_TARGET_DIR", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CLIPPY_ARGS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    report = tmp_path / "clippy-report/clippy.jsonl"

    def fresh() -> dict[str, bool]:
        records = [json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()]
        found: dict[str, bool] = {}
        for record in records:
            if record["reason"] == "compiler-artifact":
                name = record["target"]["name"]
                found[name] = found.get(name, True) and record["fresh"]
        return found

    assert clippy_state.main(["--report", str(report)]) == 0
    assert fresh() == {"first": False, "second": False}
    # A new checkout gives every file the current time.
    for path in rust.rglob("*.rs"):
        os.utime(path)
    source = rust / "second/src/lib.rs"
    source.write_text("pub fn one() -> u8 {\n    2\n}\n", encoding="utf-8")
    assert clippy_state.main(["--report", str(report)]) == 0
    assert fresh() == {"first": True, "second": False}
    source.write_text("pub fn one() -> u8 {\n    return 2;\n}\n", encoding="utf-8")
    assert clippy_state.main(["--report", str(report)]) != 0
    assert "needless_return" in report.read_text(encoding="utf-8")

    # Cargo never read this second file for the module, but a clean run refuses it.
    source.write_text("pub mod part;\n", encoding="utf-8")
    (rust / "second/src/part.rs").write_text("pub fn one() {}\n", encoding="utf-8")
    assert clippy_state.main(["--report", str(report)]) == 0
    (rust / "second/src/part").mkdir()
    (rust / "second/src/part/mod.rs").write_text("pub fn one() {}\n", encoding="utf-8")
    assert clippy_state.main(["--report", str(report)]) != 0
    assert "E0761" in report.read_text(encoding="utf-8")
    assert fresh() == {"first": True}


def test_main_saves_what_the_required_lint_job_restores() -> None:
    saver = yaml.safe_load((ROOT / compiler_state.WARM_WORKFLOW).read_text(encoding="utf-8"))
    job = saver["jobs"]["pull-request-lint-state"]
    commands = "\n".join(step.get("run", "") for step in job["steps"])
    assert f"rustup toolchain install {TOOLCHAIN} --profile minimal --component clippy" in commands
    assert "python scripts/ci/clippy_state.py --report" in commands
    refresh = "python scripts/refresh_extension_artifacts.py --trust-only"
    assert commands.index(refresh) < commands.index("scripts/ci/clippy_state.py")
    save = next(step for step in job["steps"] if step.get("uses") == "./.github/actions/save-compiler-state")
    assert save["with"] == {"family": "clippy", "directory": str(clippy_state.DEBUG)}
    assert "clippy" in compiler_state.DATED

    steps = composite_action_steps("ci-job-rust-workspace")
    named = {step.get("name"): step for step in steps}
    assert "clippy) family=clippy ;;" in named["Name the saved state this check starts from"]["run"]
    restore = named["Restore main's compiler state for this check"]
    assert restore["with"]["directory"] == str(clippy_state.DEBUG)
    validate = named["Validate the locked Rust workspace"]
    assert validate["env"]["SAVED_STATE"] == "${{ steps.test-state.outputs.restored }}"
    # Without a saved state the job runs the same command by itself.
    assert f"{' '.join(COMMAND)} > clippy-report/clippy.jsonl" in validate["run"]
