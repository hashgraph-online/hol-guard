"""Offline publication checks for the fixed Dispat product group."""

from __future__ import annotations

import hashlib
import json
import subprocess
import zipfile
from pathlib import Path

import pytest
import yaml

from scripts.ci.dispat_plan import PACKAGES, ROOT
from scripts.release import dispat_publish as publish


@pytest.fixture
def uploads(monkeypatch, tmp_path):
    commands = []

    def record(args, **options):
        assert options["check"]
        commands.append(list(map(str, args)))
        if args[0] == "signer":
            for artifact in args[5:]:
                Path(f"{artifact}.publish.attestation").write_text("signed")

    monkeypatch.setattr(publish.subprocess, "run", record)
    monkeypatch.setenv("PUBLISH_RESULT", str(tmp_path / "receipt"))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_REPOSITORY", publish.REPOSITORY)
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    monkeypatch.setenv("GITHUB_WORKFLOW_REF", f"{publish.REPOSITORY}/.github/workflows/publish.yml@refs/heads/main")
    monkeypatch.setenv("REGISTRY", "pypi")
    monkeypatch.setenv("SIGNING_PYTHON", "signer")
    monkeypatch.setenv("VERSION", "1.2.3")
    directory = tmp_path / "dist"
    directory.mkdir()
    monkeypatch.setenv("UPLOAD_DIR", str(directory))
    return commands


def wheel(directory, project, version="1.2.3"):
    base = f"{project.replace('-', '_')}-1.2.3"
    path = directory / f"{base}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(f"{base}.dist-info/METADATA", f"Name: {project}\nVersion: {version}\n")
    return path


@pytest.mark.parametrize(("package", "registry"), [("guard", "testpypi"), ("guard", "pypi"), ("scanner", "pypi")])
def test_separate_oidc_publications(uploads, tmp_path, monkeypatch, package, registry):
    artifact = wheel(tmp_path / "dist", publish.PROJECTS[package])
    monkeypatch.setenv("REGISTRY", registry)
    publish.main(package)
    sign, upload = uploads
    assert sign == ["signer", "-I", "-m", "pypi_attestations", "sign", str(artifact)]
    assert upload == [
        "uv",
        "publish",
        "--no-config",
        "--trusted-publishing",
        "always",
        "--publish-url",
        publish.INDEXES[registry],
        str(artifact),
        f"{artifact}.publish.attestation",
    ]
    assert (tmp_path / "receipt").read_text() == package


@pytest.mark.parametrize("failure", ["wrong-version", "extra-file", "mixed", "canary", "wrong-index", "wrong-job"])
def test_failed_checks_block_signing_and_publication(uploads, tmp_path, monkeypatch, failure):
    directory = tmp_path / "dist"
    wheel(directory, publish.PROJECTS["scanner"], "1.2.4" if failure == "wrong-version" else "1.2.3")
    if failure == "extra-file":
        (directory / "unexpected.json").write_text("{}")
    if failure == "mixed":
        wheel(directory, publish.PROJECTS["guard"])
    if failure == "canary":
        monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    if failure == "wrong-index":
        monkeypatch.setenv("REGISTRY", "testpypi")
    if failure == "wrong-job":
        monkeypatch.setenv("GITHUB_WORKFLOW_REF", "example-org/shop/.github/workflows/other.yml@refs/heads/main")
    with pytest.raises(ValueError):
        publish.main("scanner")
    assert not uploads
    assert not (tmp_path / "receipt").exists()


def test_upload_failure_never_reports_completion(uploads, tmp_path, monkeypatch):
    wheel(tmp_path / "dist", publish.PROJECTS["guard"])
    record = publish.subprocess.run

    def fail_upload(args, **options):
        if args[0] == "uv":
            raise subprocess.CalledProcessError(1, args)
        record(args, **options)

    monkeypatch.setattr(publish.subprocess, "run", fail_upload)
    with pytest.raises(subprocess.CalledProcessError):
        publish.main("guard")
    assert not (tmp_path / "receipt").exists()


@pytest.mark.parametrize("package", publish.FEEDS)
@pytest.mark.parametrize("channel", ["stable", "alpha"])
def test_desktop_assets_are_bound_to_the_tag_and_attested_bytes(uploads, tmp_path, monkeypatch, package, channel):
    spec = json.loads((ROOT / PACKAGES[package] / "assets.json").read_text())
    target = spec["target"]
    version = "1.2.3" if channel == "stable" else "1.3.0a1"
    tag = ("v" if channel == "stable" else "alpha/v") + version
    monkeypatch.setenv(
        "GITHUB_WORKFLOW_REF", f"{publish.REPOSITORY}/.github/workflows/{publish.FEEDS[package]}@refs/heads/main"
    )
    monkeypatch.setenv("CORE_TAG", tag)
    monkeypatch.setenv("RELEASE_CHANNEL", channel)
    monkeypatch.setenv("RELEASE_TARGET", target)
    monkeypatch.setenv("CORE_VERSION", version)
    monkeypatch.setenv("SOURCE_SHA", "a" * 40)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    base = tmp_path / "dist" / f"hol-guard-core-{version}-{target}"
    suffixes = ["", ".json", ".attested.json"]
    if package == "desktop-macos-arm64":
        suffixes.extend([".onedir.zip", ".onedir.json", ".onedir.attested.json"])
    paths = [Path(f"{base}{suffix}") for suffix in suffixes]
    for binary, manifest, marker in zip(paths[::3], paths[1::3], paths[2::3], strict=True):
        binary.write_bytes(b"sample")
        manifest.write_bytes(b"{}")
        marker.write_text(
            json.dumps(
                {
                    "version": version,
                    "sourceTag": tag,
                    "sourceCommit": "a" * 40,
                    "target": target,
                    "binarySha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                    "manifestSha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                }
            )
        )
    publish.main(package)
    assert uploads == [["gh", "release", "upload", tag, *map(str, paths), "--repo", publish.REPOSITORY]]
    paths[-3].write_bytes(b"changed")
    with pytest.raises(ValueError, match="asset binding"):
        publish.main(package)
    monkeypatch.setenv("CORE_TAG", "v2.0.0")
    with pytest.raises(ValueError, match="tag"):
        publish.main(package)
    assert len(uploads) == 1


def test_parallel_release_gates_and_trusted_automation():
    def jobs(file):
        return yaml.safe_load((ROOT / ".github/workflows" / file).read_text())["jobs"]

    checks = jobs("dispat-tests.yml")["test"]
    assert checks["strategy"]["fail-fast"] is False
    assert checks["steps"][0]["with"]["fetch-depth"] == 0
    assert "fromJSON(inputs.packages)" in checks["strategy"]["matrix"]["package"]
    assert "dispat run test --since all" in checks["steps"][-1]["run"]
    for file in ("publish.yml", *publish.FEEDS.values()):
        workflow = jobs(file)
        tests = workflow["package-tests"]
        assert tests["permissions"] == {"contents": "read"}
        assert tests["uses"] == "./.github/workflows/dispat-tests.yml"
        packages = set(json.loads(tests["with"]["packages"]))
        if file == "publish.yml":
            assert packages == PACKAGES.keys()
        else:
            assert packages == {"guard", next(name for name, feed in publish.FEEDS.items() if feed == file)}
        for name, job in workflow.items():
            if name == "build" or name.startswith(("precompile-native-", "publish-macos-", "publish-linux-")):
                assert "package-tests" in job["needs"]
                assert "needs.package-tests.result == 'success'" in job["if"]
                if name.startswith("publish-"):
                    checkout = next(
                        s for s in job["steps"] if s.get("name") == "Check out immutable release automation"
                    )
                    assert checkout["with"]["fetch-depth"] == 0
            for step in job.get("steps", []):
                if step.get("uses") == "./.publisher/.github/actions/dispat-pypi":
                    checkout = next(s for s in job["steps"] if s.get("with", {}).get("path") == ".publisher")
                    assert checkout["with"]["ref"] == "${{ github.event.pull_request.base.sha || github.sha }}"
                    assert checkout["with"]["persist-credentials"] is False
                    assert checkout["with"]["fetch-depth"] == 0
                    inputs = step["with"]
                    assert inputs["version"] == "${{ needs.build.outputs.version }}"
                    assert inputs["registry"] == job["environment"]
                    assert inputs["package"] == ("scanner" if "scanner" in inputs["packages-dir"] else "guard")


@pytest.mark.parametrize(("native", "metadata", "expected"), [(0, 0, 0), (1, 0, 1), (0, 1, 1), (1, 1, 1)])
def test_parallel_artifact_checks_must_both_pass(tmp_path, native, metadata, expected):
    workflow = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text())
    steps = workflow["jobs"]["assemble-native-guard-distributions"]["steps"]
    gate = next(step for step in steps if step.get("name") == "Validate exact native artifact set")
    assert steps.index(gate) < next(
        i for i, step in enumerate(steps) if step.get("name") == "Record aggregate immutable hashes"
    )
    # Each stub requires the other command to have started before it exits.
    stub = """uv() {
      case "$*" in
        *validate-local*) self=native; other=metadata; code=$NATIVE ;;
        *"twine check"*) self=metadata; other=native; code=$METADATA ;;
        *) return 2 ;;
      esac
      touch "$self"
      for i in {1..100}; do
        if test -f "$other"; then touch "$self.done"; return "$code"; fi
        sleep 0.02
      done
      return 2
    }
    """
    result = subprocess.run(
        ["bash", "-c", stub + gate["run"]],
        cwd=tmp_path,
        timeout=10,
        env={"NATIVE": str(native), "METADATA": str(metadata), "VERSION": "1.2.3", "SOURCE_SHA": "a" * 40},
        check=False,
    )
    assert result.returncode == expected
    assert (tmp_path / "native.done").exists() and (tmp_path / "metadata.done").exists()
