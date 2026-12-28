"""The nightly's release builds use the settings of the program they stand for."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
SETTINGS = ("CARGO_PROFILE_RELEASE_LTO", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS")


def _workflow(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _settings(environment: dict) -> tuple[str, str]:
    lto, units = (environment[name] for name in SETTINGS)
    return str(lto), str(units)


def test_nightly_wheels_are_built_like_the_published_wheels() -> None:
    published = {
        _settings(step["env"])
        for job in _workflow("release-native-wheel.yml")["jobs"].values()
        for step in job.get("steps", ())
        if SETTINGS[0] in step.get("env", {})
    }
    assert len(published) == 1
    jobs = _workflow("nightly-native.yml")["jobs"]
    for name in ("macos-build", "linux-build", "windows-build", "native-windows-evaluators"):
        assert _settings(jobs[name]["env"]) in published, name


def test_nightly_behavior_jobs_build_like_the_main_workflow() -> None:
    expected = _settings(_workflow("ci.yml")["env"])
    jobs = _workflow("nightly-native.yml")["jobs"]
    for name in ("native-platform", "extension-builder"):
        assert _settings(jobs[name]["env"]) == expected, name
