"""No network access or submitted code execution in publication checks."""

import hashlib
import json
import os
import subprocess
import time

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
    which = history.shutil.which
    monkeypatch.setattr(history.shutil, "which", lambda name, *a, **kw: "gh" if name == "gh" else which(name, *a, **kw))
    return argv


@pytest.mark.skipif(os.name != "posix", reason="descriptor-relative source reader")
def test_root_skill_uses_verified_checkout_name(tmp_path):
    from codex_plugin_scanner.release_scans import _scan
    from tests.scanner_release_fixtures import _source

    def problems(export, declared, checkout):
        tree = tmp_path / export
        tree.mkdir()
        revision, source = _source(tree, {}, root_skill=declared, script="eval(input);\n")
        commit = tmp_path / "object"
        commit.write_bytes(source.commit.encode())
        result, row, _ = _scan(tree, commit, revision, checkout)
        assert str(tmp_path) not in json.dumps(row)
        return {finding.rule_id for finding in result.findings}

    invalid = "SKILL_FRONTMATTER_INVALID"
    assert invalid not in problems("prior", "garden-notes", "garden-notes")
    assert invalid in problems("source", "source", "garden-notes")
    assert invalid in problems("garden-notes", "garden-notes", "Garden-Notes")
    assert "DANGEROUS_DYNAMIC_EXECUTION" in problems("release", "dist", "dist")
    with pytest.raises(ValueError):
        problems("current", "garden-notes", "../garden-notes")


def test_partial_sources_stop_before_network(pair, monkeypatch, tmp_path):
    monkeypatch.setattr(history, "_compare", lambda *_: pytest.fail("unexpected request"))
    with pytest.raises(SystemExit) as exc:
        main([*pair, "--source-tree", str(tmp_path)])
    assert exc.value.code == 2


@pytest.mark.skipif(os.name != "posix", reason="descriptor-relative source reader")
def test_compares_verified_exports_and_rejects_mutation(pair, tmp_path, monkeypatch, capsys):
    from tests.scanner_release_fixtures import _source

    for prefix, digit in [("previous-", "1"), ("", "2")]:
        target = tmp_path / ("tree-" + digit)
        target.mkdir()
        revision, source = _source(target, {}, script="# private fixture " + digit, plugin_only=True)
        commit = tmp_path / ("commit-" + digit)
        commit.write_bytes(source.commit.encode())
        pair[pair.index(digit * 40)] = revision
        pair.extend([f"--{prefix}source-tree", str(target), f"--{prefix}commit-object", str(commit)])

    def verified(gh, prior, current):
        checked = int(time.time())
        return (
            "verified",
            "ordered_builds_verified",
            (
                {
                    "previousRevision": prior.source_revision,
                    "currentRevision": current.source_revision,
                    "checkedAt": checked,
                    "expiresAt": checked + 86400,
                    "previousArtifactSha256": "d" * 64,
                    "currentArtifactSha256": "e" * 64,
                    "previousPublishedAt": checked - 3600,
                    "currentPublishedAt": checked - 60,
                    "commitsAhead": 1,
                },
                "example-server",
            ),
        )

    monkeypatch.setattr(history, "_compare", verified)
    assert main(pair) == 0
    raw = capsys.readouterr().out
    assert "private fixture" not in raw and str(tmp_path) not in raw and "example-server" not in raw
    comparison = json.loads(raw)["history"]["sourceComparison"]
    assert comparison["status"] == "compared"
    assert comparison["previousSnapshotSha256"] != comparison["currentSnapshotSha256"]
    assert comparison["noLongerObserved"] == comparison["new"] == 0
    report = comparison["universal"]
    decision = report["decision"]
    assert decision["scoreVersion"] == "security-score.v5"
    assert "runtime_not_observed" in decision["reasonCodes"]
    assert "verification_failed" not in decision["reasonCodes"]
    assert decision["scoreDimensions"]["maintenanceReliability"]["score"] == 25
    assert decision["tier"] == "reviewed"
    (receipt,) = report["evidence"]
    assert receipt["releaseComparison"]["currentSnapshotSha256"] == receipt["packageDigest"]
    assert receipt["releaseComparison"]["currentArtifactSha256"] != receipt["packageDigest"]
    assert report["dimensionEvidence"]["maintenanceReliability"] == {
        "coverage": "partial",
        "confidence": "low",
        **{key: receipt[key] for key in ("collectedAt", "expiresAt", "evidenceHash")},
    }
    for digit in ("1", "2"):
        path = tmp_path / ("tree-" + digit) / "server.txt"
        original = path.read_bytes()
        path.write_text("private fixture mutation")
        assert main(pair) == 1
        result = json.loads(capsys.readouterr().out)
        assert result["reason"] == "source_scan_unavailable"
        assert "noLongerObserved" not in str(result)
        path.write_bytes(original)


def test_nested_package_scope_and_incomplete_dependencies(tmp_path, monkeypatch):
    from dataclasses import replace
    from unittest.mock import Mock

    from codex_plugin_scanner import release_scans
    from codex_plugin_scanner.models import PackageSummary, ScanResult

    package = PackageSummary("plugin", "plugin", "first", name="same")
    child = ScanResult(100, "A", (), "", "first", packages=(package,))
    parent = replace(child, plugin_results=(child,))
    measurement = Mock()
    measurement.binding.return_value = {"measuredSha256": "a" * 64}

    def inspect(nested):
        result = replace(parent, plugin_results=(replace(child, packages=(nested,)),))

        def measure(_tree, _revision, _commit, options, **_kwargs):
            assert not options.include_trust
            return result, measurement, str(tmp_path)

        monkeypatch.setattr(release_scans, "measured_scan", measure)
        return release_scans._scan(tmp_path, tmp_path, "1" * 40, "example-server")[1]

    original = inspect(package)
    assert original["targets"] == 1
    assert inspect(replace(package, dependencies_incomplete=True))["incomplete"] == 1
    moved = inspect(replace(package, root_path="second"))
    assert moved["targets"] == 2
    assert original["packages"] != moved["packages"]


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
    for private in ("example-org", "Example-Server", "package", "private", "build.yml", pair[1]):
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


@pytest.mark.parametrize("mode", ["timeout", "renamed", "transfer", "case-change", "missing", "unmatched", "wrong"])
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
        if mode == "case-change" and reads > 6:
            return {"id": 12, "full_name": "Example-Org/example-server"}
        return _api(*args)

    monkeypatch.setattr(history, "_get", get)
    response = None if mode == "missing" else {"schema": history._SCHEMA, "matched": mode != "unmatched"}
    monkeypatch.setattr(history, "runtime_answer", lambda *args, **kwargs: response)
    assert main(pair) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["status"] != "verified"
    assert result["history"] is None
    if mode in ("renamed", "transfer", "case-change"):
        assert result["reason"] == "repository_changed"


def test_partial_pair_rejected_before_network(pair, monkeypatch):
    monkeypatch.setattr(history, "_verify", lambda *_: pytest.fail("unexpected request"))
    del pair[pair.index("--previous-source-ref") : pair.index("--previous-source-ref") + 2]
    with pytest.raises(SystemExit):
        main(pair)
