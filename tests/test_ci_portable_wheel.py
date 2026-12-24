"""Windows reuses the Linux-built wheel only when it matches its own runtime."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from scripts.ci import portable_wheel
from tests.support.ci_workflow import composite_action_steps, load_ci_workflow

SHA = "a" * 40
ENGINE = "b" * 64
NAME = "hol_guard-1.0.0-py3-none-any.whl"
FAST = "env.HOL_GUARD_CI_FAST_NATIVE == 'true'"


def _wheel(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(f"{portable_wheel.PREFIX}manifest.json", "{}")
        archive.writestr("codex_plugin_scanner/__init__.py", "")
    return path


@pytest.fixture(autouse=True)
def bound(monkeypatch: pytest.MonkeyPatch) -> list[set[str]]:
    seen: list[set[str]] = []

    def binding(entries: dict[str, bytes], *, source_sha: str, engine: str) -> dict[str, str] | None:
        seen.append(set(entries))
        if (source_sha, engine) != (SHA, ENGINE):
            raise ValueError("a different source")
        return {"root": "bound"} if entries else None

    monkeypatch.setattr(portable_wheel, "binding", binding)
    return seen


def test_a_wheel_from_the_same_source_is_reused(tmp_path: Path, bound, capsys) -> None:
    wheel = _wheel(tmp_path / NAME)
    assert portable_wheel.main(["--directory", str(tmp_path), "--source-sha", SHA, "--engine", ENGINE]) == 0
    assert capsys.readouterr().out.strip() == str(wheel)
    assert bound == [{f"{portable_wheel.PREFIX}manifest.json"}]


@pytest.mark.parametrize(("sha", "engine"), [("c" * 40, ENGINE), (SHA, "d" * 64)])
def test_a_wheel_from_another_source_is_built_again(tmp_path: Path, sha: str, engine: str, capsys) -> None:
    _wheel(tmp_path / NAME)
    assert portable_wheel.main(["--directory", str(tmp_path), "--source-sha", sha, "--engine", engine]) == 0
    assert capsys.readouterr().out == ""


def test_missing_ambiguous_or_damaged_wheels_are_built_again(tmp_path: Path) -> None:
    def find(directory: Path) -> Path | None:
        return portable_wheel.matching_wheel(directory, source_sha=SHA, engine=ENGINE)

    assert find(tmp_path / "absent") is None
    assert find(tmp_path) is None
    (tmp_path / NAME).write_bytes(b"not a wheel")
    assert find(tmp_path) is None
    with zipfile.ZipFile(tmp_path / NAME, "w") as archive:
        archive.writestr("codex_plugin_scanner/__init__.py", "")
    assert find(tmp_path) is None
    _wheel(tmp_path / NAME)
    _wheel(tmp_path / NAME.replace("1.0.0", "1.0.1"))
    assert find(tmp_path) is None


def test_only_ordinary_pull_requests_use_the_linux_wheel() -> None:
    evaluators = load_ci_workflow()["jobs"]["native-command-evaluators"]["steps"]
    windows = composite_action_steps("ci-job-windows-installed-wheel")
    built = [step for step in evaluators if "portable" in step.get("name", "")]
    downloaded = [step for step in windows if "portable" in step.get("name", "")]
    assert len(built) == 2
    assert len(downloaded) == 1
    assert {step["if"] for step in [*built, *downloaded]} == {FAST}
    seal = next(step["run"] for step in windows if "portable_wheel.py" in step.get("run", ""))
    # Main and the release pull request still build the wheel on Windows.
    reuse, build = seal.split("if (-not $pureWheel) {", 1)
    assert "portable_wheel.py" in reuse
    assert "uv build --wheel" in build.split("}", 1)[0]
    # The packaging script checks the reused wheel against the runtime again.
    assert "--source-sha $caps.build_sha" in build
    assert "--implementation-digest $compiler.implementation_digest" in build


def test_pi_recovery_still_runs_against_the_published_package() -> None:
    job = load_ci_workflow()["jobs"]["windows-pi-recovery"]
    assert "continue-on-error" not in job
    steps = composite_action_steps("ci-job-windows-pi-recovery")
    assert not any("continue-on-error" in step for step in steps if "pytest" in step.get("run", ""))
    proof = next(step for step in steps if "test_pi_windows_packaged_recovery.py" in step.get("run", ""))
    assert proof["env"]["HOL_GUARD_TEST_USE_INSTALLED"] == "1"
    download = next(step for step in steps if step.get("name") == "Download the native Windows wheel")
    assert download["with"]["name"] == "windows-installed-discovery-wheel"
