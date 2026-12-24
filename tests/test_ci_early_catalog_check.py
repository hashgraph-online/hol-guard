"""The catalog check that runs beside the build must never lose a failure."""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

import pytest

from scripts.ci import early_catalog_check as early
from scripts.ci import verify_native_command_program as verify
from tests.support.ci_workflow import composite_action_steps

pytestmark = pytest.mark.skipif(os.name == "nt", reason="The evaluator job runs on Linux")

CHECK = """
import os, sys, time
from pathlib import Path
time.sleep(0.2)
runtime = "rust/target/release/hol-guard-runtime"
compiler = "rust/target/release/guard-command-source"
assert sys.argv[1:] == ["--compiler", compiler, "--prepare-directory", "--wait-for-runtime", runtime]
print("checked", Path(sys.argv[2]).read_text())
with open(os.environ["GITHUB_ENV"], "a") as handle:
    handle.write("HOL_GUARD_BUILD_SOURCE_COMPILER=/compiler\\n")
raise SystemExit({status})
"""


def _root(tmp_path: Path, status: int = 0) -> Path:
    root = tmp_path / "root"
    script = root / early.CHECK
    script.parent.mkdir(parents=True)
    script.write_text(CHECK.replace("{status}", str(status)))
    (root / early.COMPILER).parent.mkdir(parents=True)
    return root


def _build(root: Path, content: str = "compiler") -> None:
    (root / early.RUNTIME).write_text(content)
    (root / early.COMPILER).write_text(content)


@pytest.fixture(autouse=True)
def _step_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_ENV", str(tmp_path / "step-environment"))


def test_check_runs_beside_the_build_and_hands_over_its_result(tmp_path, monkeypatch, capfd) -> None:
    root, directory = _root(tmp_path), tmp_path / "early"
    assert early.start(directory, root) == 0
    time.sleep(0.5)
    assert not (directory / "claim").exists()
    _build(root)
    monkeypatch.setenv("GITHUB_ENV", str(tmp_path / "later-step"))
    assert early.finish(directory, root) == 0
    assert "checked compiler" in capfd.readouterr().out
    assert (tmp_path / "later-step").read_text() == "HOL_GUARD_BUILD_SOURCE_COMPILER=/compiler\n"
    # The step that started the check has ended, so nothing may be written there.
    assert not (tmp_path / "step-environment").exists()


def test_failed_check_fails_the_job_and_shows_its_output(tmp_path, capfd) -> None:
    root, directory = _root(tmp_path, status=7), tmp_path / "early"
    early.start(directory, root)
    _build(root)
    assert early.finish(directory, root) == 1
    assert "checked compiler" in capfd.readouterr().out
    assert not (tmp_path / "step-environment").exists()


def test_caller_checks_when_nothing_checked_this_compiler(tmp_path) -> None:
    root, directory = _root(tmp_path), tmp_path / "early"
    # A restored build starts nothing.
    _build(root)
    assert early.start(directory, root) == 0
    assert not directory.exists()
    assert early.finish(directory, root) == early.NOT_CHECKED
    (root / early.COMPILER).unlink()
    assert early.start(directory, root) == 0
    assert not directory.exists()
    # A result for another program is not a result for this one.
    (root / early.RUNTIME).unlink()
    early.start(directory, root)
    _build(root, "first")
    while not (directory / "ended").exists():
        time.sleep(0.05)
    for program in (early.COMPILER, early.RUNTIME):
        (root / program).write_text("second")
        assert early.finish(directory, root) == early.NOT_CHECKED
        (root / program).write_text("first")
    assert early.finish(directory, root) == 0
    (tmp_path / "step-environment").unlink()
    assert not (tmp_path / "step-environment").exists()


def test_check_that_never_ends_fails(tmp_path) -> None:
    root, directory = _root(tmp_path), tmp_path / "early"
    directory.mkdir()
    _build(root)
    (directory / "claim").mkdir()
    assert early.finish(directory, root, seconds=0.2) == 1


def test_late_check_never_runs_beside_the_callers_own(tmp_path) -> None:
    root, directory = _root(tmp_path), tmp_path / "early"
    directory.mkdir()
    _build(root)
    assert early.finish(directory, root, grace=0.0) == early.NOT_CHECKED
    assert early.wait(directory, root) == early.NOT_CHECKED
    assert not (directory / "ended").exists()


def test_wait_gives_up_without_a_compiler(tmp_path) -> None:
    root, directory = _root(tmp_path), tmp_path / "early"
    directory.mkdir()
    assert early.wait(directory, root, seconds=0.1) == early.NOT_CHECKED
    assert not (directory / "claim").exists()


def test_directory_waits_for_the_runtime_the_build_is_still_making(tmp_path) -> None:
    runtime = tmp_path / "runtime"
    with pytest.raises(SystemExit, match="runtime was never built"):
        verify._wait_for(runtime, seconds=0.1)
    runtime.touch()
    verify._wait_for(runtime, seconds=0.0)


def test_action_starts_the_check_before_the_build_and_joins_it() -> None:
    steps = composite_action_steps("ci-job-native-command-build")
    names = [step.get("name") for step in steps]
    begin = names.index("Check the catalogs as soon as the source compiler is built")
    build = names.index("Build the evaluators for an ordinary pull request")
    verify = names.index("Verify generated native command catalogs before pytest fan-out")
    python = next(i for i, step in enumerate(steps) if step.get("uses") == "./.github/actions/setup-ci-python")
    assert python < begin < build < verify
    assert "inputs.prepare-directory == 'true'" in steps[begin]["if"]
    assert steps[build]["if"] in " ".join(steps[begin]["if"].split())
    assert "early_catalog_check.py start" in steps[begin]["run"]
    assert "early_catalog_check.py finish" in steps[verify]["run"]
    assert not any(step.get("continue-on-error") for step in steps)


@pytest.mark.parametrize(("early_status", "full_status", "expected"), [(0, 9, 0), (1, 0, 1), (3, 0, 0), (3, 4, 4)])
def test_verify_step_never_drops_a_failure(tmp_path, early_status, full_status, expected) -> None:
    step = next(
        step
        for step in composite_action_steps("ci-job-native-command-build")
        if step.get("name") == "Verify generated native command catalogs before pytest fan-out"
    )
    tools = tmp_path / "bin"
    tools.mkdir()
    for name, status in (("python3", early_status), ("uv", full_status)):
        (tools / name).write_text(f"#!/bin/sh\nexit {status}\n")
        (tools / name).chmod(0o755)
    environment = {
        "PATH": f"{tools}{os.pathsep}/usr/bin{os.pathsep}/bin",
        "PREPARE_DIRECTORY": "true",
        "EVENT_NAME": "pull_request",
        "BASE_SHA": "base",
        "GITHUB_WORKSPACE": str(tmp_path),
        "RUNNER_TEMP": str(tmp_path),
    }
    completed = subprocess.run(["bash", "-eo", "pipefail", "-c", step["run"]], env=environment, timeout=20)
    assert completed.returncode == expected
