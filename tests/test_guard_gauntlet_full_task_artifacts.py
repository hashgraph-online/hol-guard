"""PR-head full tasks download a CI artifact by name; pin that name to what ci.yml uploads."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

import pytest
import yaml

from ci.gauntlet import full_task_docker_inputs as inputs_mod

CI_YML = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
HEAD = "c" * 40
BASE = "b" * 40
MERGE = "e" * 40


def _upload_steps() -> dict[str, dict]:
    """Every upload-artifact step in ci.yml, keyed by artifact name, with its job's steps."""
    workflow = yaml.safe_load(CI_YML.read_text())
    uploads: dict[str, dict] = {}
    for job in workflow["jobs"].values():
        steps = job.get("steps", [])
        for step in steps:
            if str(step.get("uses", "")).startswith("actions/upload-artifact@"):
                uploads[step["with"]["name"]] = {"step": step, "job_steps": steps}
    return uploads


def test_pr_head_wheel_artifact_is_uploaded_by_ci():
    uploads = _upload_steps()
    assert inputs_mod.PR_HEAD_WHEEL_ARTIFACT in uploads, sorted(uploads)
    upload = uploads[inputs_mod.PR_HEAD_WHEEL_ARTIFACT]
    assert upload["step"]["with"]["path"].endswith("hol_guard-*.whl")
    scripts = "\n".join(str(step.get("run", "")) for step in upload["job_steps"])
    assert f"--platform-tag {inputs_mod.AMD_WHEEL_TAG}" in scripts
    assert "--source-sha" in scripts


def _native_wheel(path: Path, *, sha: str, tag: str = inputs_mod.AMD_WHEEL_TAG, runtime: bytes = b"elf") -> None:
    manifest = {"source_sha": sha, "platform_tag": tag, "runtime_sha256": hashlib.sha256(runtime).hexdigest()}
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("codex_plugin_scanner/_native/hol-guard-runtime", runtime)
        archive.writestr("codex_plugin_scanner/_native/runtime-manifest.json", json.dumps(manifest))


def _fake_ci(
    monkeypatch, *, wheel_sha: str, tag: str = inputs_mod.AMD_WHEEL_TAG, parents: tuple[str, ...] = ()
) -> list[list[str]]:
    calls: list[list[str]] = []

    def fake_run(args, **_kwargs):
        calls.append(args)
        if args[:3] == ["gh", "run", "list"]:
            return json.dumps([{"databaseId": 7, "conclusion": "success", "status": "completed"}])
        if args[:3] == ["gh", "run", "download"]:
            dest = Path(args[args.index("-D") + 1])
            dest.mkdir(parents=True)
            _native_wheel(dest / f"hol_guard-1.0.0-py3-none-{tag}.whl", sha=wheel_sha, tag=tag)
            return ""
        if args[:2] == ["gh", "api"] and args[2].endswith(f"/commits/{wheel_sha}"):
            return json.dumps(list(parents))
        raise AssertionError(args)

    monkeypatch.setattr(inputs_mod, "run", fake_run)
    monkeypatch.setattr(inputs_mod, "download_wheelhouse", lambda *_args, **_kwargs: None)
    return calls


def test_pr_head_source_installs_the_ci_native_wheel(monkeypatch, tmp_path):
    calls = _fake_ci(monkeypatch, wheel_sha=HEAD)
    source = inputs_mod.pr_head_source(HEAD, tmp_path, "image")
    downloads = [call for call in calls if call[:3] == ["gh", "run", "download"]]
    assert len(downloads) == 1
    assert downloads[0][downloads[0].index("-n") + 1] == inputs_mod.PR_HEAD_WHEEL_ARTIFACT
    name = f"hol_guard-1.0.0-py3-none-{inputs_mod.AMD_WHEEL_TAG}.whl"
    wheel = tmp_path / "wheelhouse" / name
    assert source.requirement == f"{inputs_mod.WHEELHOUSE_MOUNT}/{name}"
    assert source.expected_sha == HEAD
    assert source.runtime is None
    assert source.platform == inputs_mod.PLATFORM
    assert source.wheel_sha256 == hashlib.sha256(wheel.read_bytes()).hexdigest()


def test_pr_head_source_accepts_the_pull_request_merge_build(monkeypatch, tmp_path):
    # A pull_request CI run builds GitHub's merge of the head into the base, not the head itself.
    _fake_ci(monkeypatch, wheel_sha=MERGE, parents=(BASE, HEAD))
    source = inputs_mod.pr_head_source(HEAD, tmp_path, "image")
    assert source.label == f"pr-head:{HEAD[:12]}"
    assert source.expected_sha == MERGE


@pytest.mark.parametrize("parents", [(), (BASE,), (HEAD, BASE), (BASE, "d" * 40)])
def test_pr_head_source_rejects_a_wheel_from_another_head(monkeypatch, tmp_path, parents):
    _fake_ci(monkeypatch, wheel_sha=MERGE, parents=parents)
    with pytest.raises(RuntimeError, match="embedded source sha"):
        inputs_mod.pr_head_source(HEAD, tmp_path, "image")


def test_pr_head_source_rejects_a_wheel_for_another_platform(monkeypatch, tmp_path):
    _fake_ci(monkeypatch, wheel_sha=HEAD, tag=inputs_mod.ARM_WHEEL_TAG)
    with pytest.raises(RuntimeError, match="expected one"):
        inputs_mod.pr_head_source(HEAD, tmp_path, "image")
