"""No network access or submitted code execution in publication checks."""

import hashlib
import json
import subprocess

import pytest

from codex_plugin_scanner import release_provenance as history
from codex_plugin_scanner.cli import main


@pytest.fixture
def pair(tmp_path, monkeypatch):
    argv = ["verify-release"]
    for prefix, digit in [("", "2"), ("previous-", "1")]:
        artifact = tmp_path / f"package-{digit}.zip"
        artifact.write_bytes(digit.encode())
        bundle = tmp_path / f"build-{digit}"
        bundle.write_bytes(b"private bundle")
        if prefix:
            argv.append("--previous-artifact")
        argv.extend(
            [
                str(artifact),
                f"--{prefix}bundle",
                str(bundle),
                f"--{prefix}source-revision",
                digit * 40,
                f"--{prefix}source-ref",
                f"refs/tags/v1.0.{digit}",
            ]
        )
    argv.extend(
        [
            "--repository",
            "example-org/example-server",
            "--repository-id",
            "12",
            "--workflow",
            ".github/workflows/build.yml",
            "--format",
            "json",
        ]
    )
    monkeypatch.setattr(history.shutil, "which", lambda _: "gh")
    return argv


def _api(gh, path, select):
    assert gh == "gh"
    assert path.split("/")[:2] == ["repositories", "12"]
    if "/releases/tags/" in path:
        digit = path[-1]
        return {
            "id": int(digit),
            "tag_name": f"v1.0.{digit}",
            "immutable": True,
            "draft": False,
            "prerelease": False,
            "published_at": f"2025-01-0{digit}T00:00:00Z",
            "assets": [
                {
                    "name": "package.zip",
                    "digest": "sha256:" + hashlib.sha256(digit.encode()).hexdigest(),
                    "state": "uploaded",
                }
            ],
        }
    if "/commits/" in path:
        assert "/commits/refs%2Ftags%2Fv1.0." in path
        return {"sha": path[-1] * 40}
    if "/compare/" in path:
        assert path.endswith("1" * 40 + "..." + "2" * 40 + "?per_page=1")
        return {"base": "1" * 40, "ancestor": "1" * 40, "status": "ahead", "ahead": 2, "behind": 0}
    return {"id": 12, "full_name": "Example-Org/Example-Server"}


def _verified(args, gh, artifact, bundle):
    assert artifact.read_text() == args.source_revision[0]
    assert bundle.suffix == ".jsonl"
    assert bundle.read_bytes() == b"private bundle"
    return "verified", "expected_build_verified"


@pytest.mark.parametrize("override", [{}, {"extra": "private"}, {"expiresAt": 0}, {"commitsAhead": True}])
def test_history_projects_only_compared_evidence(pair, monkeypatch, capsys, override):
    monkeypatch.setattr(history, "_verify", _verified)
    monkeypatch.setattr(history, "_get", _api)

    def compare(feature, command, payload, **options):
        request = json.loads(payload)
        assert request["observed_id"] == 12
        assert request["prior"]["resolved"] == "1" * 40
        assert request["current"]["resolved"] == "2" * 40
        assert request["comparison"]["ahead"] == 2
        return {
            "schema": request["schema"],
            "previousRevision": "1" * 40,
            "currentRevision": "2" * 40,
            "previousArtifactSha256": hashlib.sha256(b"1").hexdigest(),
            "currentArtifactSha256": hashlib.sha256(b"2").hexdigest(),
            "previousPublishedAt": 1735689600,
            "currentPublishedAt": 1735776000,
            "commitsAhead": 2,
            "checkedAt": 1760000000,
            "expiresAt": 1760086400,
            **override,
        }

    monkeypatch.setattr(history, "runtime_answer", compare)
    assert main(pair) == int(bool(override))
    output = capsys.readouterr().out
    assert json.loads(output)["status"] == ("unavailable" if override else "verified")
    for private in ("example-org", "package", "private", "build.yml", pair[1]):
        assert private not in output


@pytest.mark.parametrize("invalid", ["1", "2"])
def test_failure_stops_before_api(pair, monkeypatch, capsys, invalid):
    def verify(args, *rest):
        return (
            ("unverified", "provenance_not_verified") if args.source_revision[0] == invalid else _verified(args, *rest)
        )

    monkeypatch.setattr(history, "_verify", verify)
    monkeypatch.setattr(history, "_get", lambda *_: pytest.fail("unexpected request"))
    assert main(pair) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "unverified"


@pytest.mark.parametrize("mode", ["timeout", "renamed", "transfer", "missing", "unmatched", "wrong"])
def test_incomplete_history_never_verifies(pair, monkeypatch, capsys, mode):
    monkeypatch.setattr(history, "_verify", _verified)
    reads = 0

    def get(*args):
        nonlocal reads
        reads += 1
        if mode == "timeout":
            raise subprocess.TimeoutExpired("private", 15)
        if mode == "renamed":
            return {"id": 12, "full_name": "example-org/other"}
        if mode == "transfer" and reads > 6:
            return {"id": 13, "full_name": "example-org/example-server"}
        return _api(*args)

    monkeypatch.setattr(history, "_get", get)
    response = None if mode == "missing" else {"schema": history._SCHEMA, "matched": mode != "unmatched"}
    monkeypatch.setattr(history, "runtime_answer", lambda *args, **kwargs: response)
    assert main(pair) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["status"] != "verified"
    assert result["history"] is None
    if mode in ("renamed", "transfer"):
        assert result["reason"] == "repository_changed"


def test_partial_pair_rejected_before_network(pair, monkeypatch):
    monkeypatch.setattr(history, "_verify", lambda *_: pytest.fail("unexpected request"))
    del pair[pair.index("--previous-source-ref") : pair.index("--previous-source-ref") + 2]
    with pytest.raises(SystemExit):
        main(pair)
