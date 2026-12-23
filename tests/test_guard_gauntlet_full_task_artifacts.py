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
BUILT = "e" * 40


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
    root = inputs_mod.PR_HEAD_WHEEL_ARTIFACT
    assert upload["step"]["with"]["path"].splitlines() == [
        f"{root}/hol_guard-*.whl",
        f"{root}/runtime-source-sha.txt",
        f"{root}/release-assets/**",
    ]
    scripts = "\n".join(str(step.get("run", "")) for step in upload["job_steps"])
    assert f"--platform-tag {inputs_mod.AMD_WHEEL_TAG}" in scripts
    assert "--source-sha" in scripts


def _native_wheel(
    path: Path,
    *,
    sha: str,
    tag: str = inputs_mod.AMD_WHEEL_TAG,
    runtime: bytes = b"elf",
    runtime_sha256: str | None = None,
) -> None:
    digest = runtime_sha256 or hashlib.sha256(runtime).hexdigest()
    manifest = {"source_sha": sha, "platform_tag": tag, "runtime_sha256": digest}
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("codex_plugin_scanner/_native/hol-guard-runtime", runtime)
        archive.writestr("codex_plugin_scanner/_native/runtime-manifest.json", json.dumps(manifest))


def _fake_ci(
    monkeypatch,
    *,
    wheel_sha: str,
    tag: str = inputs_mod.AMD_WHEEL_TAG,
    file_tag: str | None = None,
    run_head: str = HEAD,
    runtime_sha256: str | None = None,
) -> list[list[str]]:
    calls: list[list[str]] = []

    def fake_run(args, **_kwargs):
        calls.append(args)
        if args[:3] == ["gh", "run", "list"]:
            return json.dumps([{"databaseId": 7, "conclusion": "success", "status": "completed", "headSha": run_head}])
        if args[:3] == ["gh", "run", "download"]:
            dest = Path(args[args.index("-D") + 1])
            dest.mkdir(parents=True)
            name = f"hol_guard-1.0.0-py3-none-{file_tag or tag}.whl"
            _native_wheel(dest / name, sha=wheel_sha, tag=tag, runtime_sha256=runtime_sha256)
            return ""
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
    assert source.label == f"pr-head:{HEAD[:12]}"
    assert source.requirement == f"{inputs_mod.WHEELHOUSE_MOUNT}/{name}"
    assert source.expected_sha == HEAD
    assert source.runtime is None
    assert source.platform == inputs_mod.PLATFORM
    assert source.wheel_sha256 == hashlib.sha256(wheel.read_bytes()).hexdigest()


def test_pr_head_source_expects_the_commit_that_built_the_runtime(monkeypatch, tmp_path):
    # CI reuses a runtime cached on identical native sources, or builds GitHub's pull-request merge,
    # so the sealed manifest can name another commit. The executor must check against that commit.
    _fake_ci(monkeypatch, wheel_sha=BUILT)
    source = inputs_mod.pr_head_source(HEAD, tmp_path, "image")
    assert source.label == f"pr-head:{HEAD[:12]}"
    assert source.expected_sha == BUILT


def test_pr_head_source_needs_a_run_of_the_requested_head(monkeypatch, tmp_path):
    _fake_ci(monkeypatch, wheel_sha=HEAD, run_head=BUILT)
    with pytest.raises(RuntimeError, match="no successful CI run"):
        inputs_mod.pr_head_source(HEAD, tmp_path, "image")


@pytest.mark.parametrize(
    ("manifest_tag", "runtime_sha256"),
    [(inputs_mod.ARM_WHEEL_TAG, None), (inputs_mod.AMD_WHEEL_TAG, "0" * 64)],
    ids=["arm64-manifest", "wrong-runtime-digest"],
)
def test_pr_head_source_rejects_a_manifest_that_does_not_describe_the_runtime(
    monkeypatch, tmp_path, manifest_tag, runtime_sha256
):
    _fake_ci(
        monkeypatch,
        wheel_sha=HEAD,
        tag=manifest_tag,
        file_tag=inputs_mod.AMD_WHEEL_TAG,
        runtime_sha256=runtime_sha256,
    )
    with pytest.raises(RuntimeError, match="does not describe its runtime"):
        inputs_mod.pr_head_source(HEAD, tmp_path, "image")


def test_pr_head_source_rejects_a_wheel_for_another_platform(monkeypatch, tmp_path):
    _fake_ci(monkeypatch, wheel_sha=HEAD, tag=inputs_mod.ARM_WHEEL_TAG)
    with pytest.raises(RuntimeError, match="expected one"):
        inputs_mod.pr_head_source(HEAD, tmp_path, "image")


@pytest.mark.parametrize(
    ("tag", "platform"),
    [(inputs_mod.AMD_WHEEL_TAG, inputs_mod.PLATFORM), (inputs_mod.ARM_WHEEL_TAG, inputs_mod.ARM_PLATFORM)],
)
def test_wheel_source_runs_a_downloaded_wheel_on_its_own_platform(monkeypatch, tmp_path, tag, platform):
    seen: list[str] = []
    monkeypatch.setattr(inputs_mod, "download_wheelhouse", lambda *_args, **kwargs: seen.append(kwargs["platform"]))
    wheel = tmp_path / f"hol_guard-1.0.0-py3-none-{tag}.whl"
    _native_wheel(wheel, sha=HEAD, tag=tag)
    assert inputs_mod.wheel_platform(wheel) == platform
    source = inputs_mod.wheel_source(wheel, HEAD, tmp_path / "inputs", "image")
    assert (source.platform, source.expected_sha, seen) == (platform, HEAD, [platform])
    with pytest.raises(RuntimeError, match="embedded source sha"):
        inputs_mod.wheel_source(wheel, BUILT, tmp_path / "again", "image")


def test_wheel_platform_reads_a_symlinked_wheel_by_its_target(tmp_path):
    wheel = tmp_path / f"hol_guard-1.0.0-py3-none-{inputs_mod.ARM_WHEEL_TAG}.whl"
    _native_wheel(wheel, sha=HEAD, tag=inputs_mod.ARM_WHEEL_TAG)
    link = tmp_path / "latest.whl"
    link.symlink_to(wheel)
    assert inputs_mod.wheel_platform(link) == inputs_mod.ARM_PLATFORM
