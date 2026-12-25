"""Windows reuses the Linux-built wheel only when it matches its own runtime."""

from __future__ import annotations

import subprocess
import sys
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


def test_loading_the_helper_keeps_the_ci_package_importable() -> None:
    root = Path(portable_wheel.__file__).resolve().parents[2]
    code = "import scripts.ci.portable_wheel, ci.gauntlet"
    result = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr


def test_only_ordinary_pull_requests_use_the_linux_wheel() -> None:
    jobs = load_ci_workflow()["jobs"]
    linux = jobs["dashboard-integration-wheel"]["steps"]
    windows = composite_action_steps("ci-job-windows-installed-wheel")
    built = [step for step in linux if "portable" in step.get("name", "")]
    downloaded = [step for step in windows if "portable" in step.get("name", "")]
    assert len(built) == 2
    assert len(downloaded) == 2
    uploaded = "steps.portable-wheel.outcome == 'success'"
    received = f"{FAST} && steps.portable-wait.outcome == 'success'"
    assert [step["if"] for step in [*built, *downloaded]] == [FAST, uploaded, FAST, received]
    # Windows waits for the upload itself, so nothing slower may come before it.
    assert "dashboard-integration-wheel" not in jobs["windows-installed-wheel"]["needs"]
    names = [step.get("name") for step in linux]
    pure = names.index("Build the universal wheel")
    assert [linux.index(step) for step in built] == [pure + 1, pure + 2]
    assert names.index("Seal the native wheel") == pure + 3
    # Building and checking the bundle both run the compiler this commit built.
    compiler = {"HOL_GUARD_BUILD_SOURCE_COMPILER": "rust/target/release/guard-command-source"}
    assert [linux[index]["env"] for index in (pure, pure + 1, pure + 3)] == [compiler] * 3
    wait, download = downloaded
    assert "python -m scripts.ci.wait_for_run_job dashboard-integration-wheel " in " ".join(wait["run"].split())
    assert f'--step "{built[1]["name"]}"' in wait["run"]
    assert built[1]["with"]["name"] == download["with"]["name"]
    # Cached evaluators name another commit, and Windows accepts only its own.
    assert 'if [[ "$SOURCE_SHA" == "$GITHUB_SHA" ]]; then' in built[0]["run"]
    assert 'HOL_GUARD_BUNDLE_SOURCE_SHA="$GITHUB_SHA" uv build --wheel' in built[0]["run"]
    seal = next(step["run"] for step in windows if "portable_wheel.py" in step.get("run", ""))
    # Main and the release pull request still build the wheel on Windows.
    reuse, build = seal.split("if (-not $pureWheel) {", 1)
    assert "portable_wheel.py" in reuse
    assert "uv build --wheel" in build.split("}", 1)[0]
    # The packaging script checks the reused wheel against the runtime again.
    assert "--source-sha $caps.build_sha" in build
    assert "--implementation-digest $compiler.implementation_digest" in build


def test_a_lost_linux_wheel_never_blocks_a_job() -> None:
    jobs = load_ci_workflow()["jobs"]
    linux = jobs["dashboard-integration-wheel"]["steps"]
    windows = composite_action_steps("ci-job-windows-installed-wheel")
    # The wait is for speed alone: a failed Linux job still lets Windows build.
    assert "dashboard-integration-wheel" not in jobs["windows-installed-wheel"]["if"]
    assert "!cancelled()" in jobs["windows-installed-wheel"]["if"]
    shared = [step for step in [*linux, *windows] if "portable" in step.get("name", "")]
    assert len(shared) == 4
    assert all(step["continue-on-error"] is True for step in shared)
    # A rerun of the job uploads the wheel again under the same name.
    upload = next(step for step in shared if step.get("with", {}).get("path", "").endswith("none-any.whl"))
    assert upload["with"]["overwrite"] is True
    # A failed download can leave part of a wheel behind, so its outcome decides.
    seal = next(step for step in windows if "portable_wheel.py" in step.get("run", ""))
    assert seal["env"]["PORTABLE_WHEEL_DOWNLOAD"] == "${{ steps.portable-wheel.outcome }}"
    assert "continue-on-error" not in seal
    guard = seal["run"].index("if ($env:PORTABLE_WHEEL_DOWNLOAD -eq 'success')")
    assert guard < seal["run"].index("portable_wheel.py") < seal["run"].index("if (-not $pureWheel)")


def test_pi_recovery_still_runs_against_the_published_package() -> None:
    job = load_ci_workflow()["jobs"]["windows-pi-recovery"]
    assert "continue-on-error" not in job
    steps = composite_action_steps("ci-job-windows-pi-recovery")
    assert not any("continue-on-error" in step for step in steps if "pytest" in step.get("run", ""))
    proof = next(step for step in steps if "test_pi_windows_packaged_recovery.py" in step.get("run", ""))
    assert proof["env"]["HOL_GUARD_TEST_USE_INSTALLED"] == "1"
    download = next(step for step in steps if step.get("name") == "Download the native Windows wheel")
    assert download["with"]["name"] == "windows-installed-discovery-wheel"
