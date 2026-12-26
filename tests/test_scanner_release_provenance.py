"""Tests for the scanner's opt-in release provenance command."""

import hashlib
import json
import subprocess
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from codex_plugin_scanner import release_provenance
from codex_plugin_scanner.cli import main


@pytest.fixture(scope="module")
def provenance_schema():
    path = Path(__file__).resolve().parents[1] / "docs/guard/schemas/github-release-provenance.v1.schema.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


@pytest.fixture
def command(tmp_path):
    artifact = tmp_path / "release.whl"
    artifact.write_bytes(b"release bytes")
    bundle = tmp_path / "bundle.jsonl"
    bundle.write_bytes(b"bundle bytes")
    return [
        "verify-release",
        str(artifact),
        "--bundle",
        str(bundle),
        "--repository",
        "example/release",
        "--repository-id",
        "42",
        "--source-revision",
        "a" * 40,
        "--source-ref",
        "refs/tags/v1.2.0+build.1",
        "--workflow",
        ".github/workflows/publish.yml",
        "--format",
        "json",
    ]


@pytest.mark.parametrize(
    ("exit_code", "verifier_stdout", "status", "reason"),
    [
        (0, b'["42"]', "verified", "expected_build_verified"),
        (0, b'["41"]', "unverified", "repository_id_not_verified"),
        (1, b"private verifier diagnostic", "unverified", "provenance_not_verified"),
        (0, b"invalid output", "unavailable", "invalid_verifier_response"),
    ],
)
def test_release_provenance_checks_exact_snapshot_and_policy(
    command, tmp_path, monkeypatch, capsys, exit_code, verifier_stdout, status, reason, provenance_schema
):
    monkeypatch.setattr(release_provenance.shutil, "which", lambda _: "/opt/bin/gh")

    def verify(args, **kwargs):
        if args == ["/opt/bin/gh", "--version"]:
            return subprocess.CompletedProcess(args, 0, stdout=b"gh version 2.102.0 (2026-09-30)\n")
        assert args[:3] == ["/opt/bin/gh", "attestation", "verify"]
        assert args[args.index("--source-digest") + 1] == "a" * 40
        assert args[args.index("--source-ref") + 1] == "refs/tags/v1.2.0+build.1"
        assert args[args.index("--signer-workflow") + 1] == "example/release/.github/workflows/publish.yml"
        assert args[args.index("--repo") + 1] == "example/release"
        assert args[args.index("--hostname") + 1] == "github.com"
        assert kwargs["timeout"] == 45
        assert Path(args[3]).read_bytes() == b"release bytes"
        assert Path(args[args.index("--bundle") + 1]).read_bytes() == b"bundle bytes"
        assert not Path(args[3]).is_relative_to(tmp_path)
        return subprocess.CompletedProcess(args, exit_code, stdout=verifier_stdout)

    monkeypatch.setattr(release_provenance.subprocess, "run", verify)
    assert main(command) == int(status != "verified")
    output = capsys.readouterr()
    report = json.loads(output.out)
    provenance_schema.validate(report)
    assert report["status"] == status
    assert report["reason"] == reason
    assert report["artifactSha256"] == hashlib.sha256(b"release bytes").hexdigest()
    assert report["bundleSha256"] == hashlib.sha256(b"bundle bytes").hexdigest()
    assert report["expected"]["repositoryId"] == "42"
    for key in ("repository", "repositoryId", "signerWorkflow"):
        expected = report["expected"]
        assert not provenance_schema.is_valid({**report, "expected": {**expected, key: expected[key] + "\n"}})
    assert "private verifier diagnostic" not in output.out + output.err
    assert str(tmp_path) not in output.out + output.err
    assert not provenance_schema.is_valid({**report, "reason": "unknown_reason"})
    assert not provenance_schema.is_valid({**report, "bundleSha256": None})
    assert not provenance_schema.is_valid({**report, "rawDiagnostics": "private diagnostic"})
    assert not provenance_schema.is_valid(
        {**report, "expected": {**report["expected"], "sourceRef": "refs/tags/example.lock/v1"}}
    )


@pytest.mark.parametrize(
    "version_output",
    [b"gh version 2.101.0\n", b"gh version 2.102.0-rc.1\n", b"private verifier diagnostic"],
)
def test_unsupported_github_cli_never_verifies(command, monkeypatch, capsys, version_output, provenance_schema):
    monkeypatch.setattr(release_provenance.shutil, "which", lambda _: "/opt/bin/gh")

    def run(args, **kwargs):
        assert args == ["/opt/bin/gh", "--version"]
        assert kwargs["stderr"] == subprocess.DEVNULL
        return subprocess.CompletedProcess(args, 0, stdout=version_output)

    monkeypatch.setattr(release_provenance.subprocess, "run", run)
    assert main(command) == 1
    output = capsys.readouterr()
    report = json.loads(output.out)
    provenance_schema.validate(report)
    assert report["status"] == "unavailable"
    assert report["reason"] == "github_cli_version_unsupported"
    assert "private verifier diagnostic" not in output.out + output.err


def test_oversized_bundle_does_not_invoke_verifier(command, monkeypatch, capsys, provenance_schema):
    monkeypatch.setattr(release_provenance.shutil, "which", lambda _: "/opt/bin/gh")
    monkeypatch.setattr(release_provenance, "_MAX_BUNDLE_BYTES", 4)

    def unexpected_run(*args, **kwargs):
        pytest.fail("oversized input reached verifier")

    monkeypatch.setattr(release_provenance.subprocess, "run", unexpected_run)
    assert main(command) == 1
    report = json.loads(capsys.readouterr().out)
    provenance_schema.validate(report)
    assert report["reason"] == "release_input_unreadable"
    assert report["artifactSha256"] is not None
    assert report["bundleSha256"] is None


def test_cleanup_failure_preserves_both_digests(command, monkeypatch, capsys, provenance_schema):
    class FailedCleanup(release_provenance.TemporaryDirectory):
        def __exit__(self, *args):
            super().__exit__(*args)
            raise OSError("cleanup failed")

    monkeypatch.setattr(release_provenance, "TemporaryDirectory", FailedCleanup)
    monkeypatch.setattr(release_provenance.shutil, "which", lambda _: "/opt/bin/gh")
    monkeypatch.setattr(release_provenance, "_verify", lambda *args: ("verified", "expected_build_verified"))
    assert main(command) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "unavailable"
    assert report["reason"] == "release_input_unreadable"
    assert report["artifactSha256"] and report["bundleSha256"]
    provenance_schema.validate(report)
    assert not provenance_schema.is_valid({**report, "artifactSha256": None})


def test_missing_github_cli_produces_unavailable_result(command, monkeypatch, capsys, provenance_schema):
    monkeypatch.setattr(release_provenance.shutil, "which", lambda _: None)
    assert main(command) == 1
    report = json.loads(capsys.readouterr().out)
    provenance_schema.validate(report)
    assert report["status"] == "unavailable"
    assert report["reason"] == "github_cli_missing"
    assert report["artifactSha256"] is None
    assert report["bundleSha256"] is None


def test_verifier_timeout_keeps_both_digests(command, monkeypatch, capsys, provenance_schema):
    monkeypatch.setattr(release_provenance.shutil, "which", lambda _: "/opt/bin/gh")

    def timeout(args, **kwargs):
        raise subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(release_provenance.subprocess, "run", timeout)
    assert main(command) == 1
    report = json.loads(capsys.readouterr().out)
    provenance_schema.validate(report)
    assert report["reason"] == "verifier_unavailable"
    assert report["artifactSha256"] is not None
    assert report["bundleSha256"] is not None


@pytest.mark.parametrize("invalid_ref", ["refs/heads/main", "refs/tags/", "refs/tags/foo..bar", "refs/tags/a.lock/b"])
def test_command_rejects_invalid_release_tag_refs(command, capsys, invalid_ref):
    command[command.index("--source-ref") + 1] = invalid_ref
    with pytest.raises(SystemExit) as error:
        main(command)
    assert error.value.code == 2
    assert "verify-release requires a valid --source-ref" in capsys.readouterr().err
