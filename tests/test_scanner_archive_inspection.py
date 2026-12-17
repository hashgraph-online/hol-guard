"""Bounded inspection of shipped tar packages from the normal scanner path."""

import io
import json
import tarfile
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.security_archives import ArchiveCoverage, exclude_binary
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin


def _bundle(path, name, data):
    with tarfile.open(path, "w:gz") as archive:
        entry = tarfile.TarInfo(name)
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))


@pytest.mark.parametrize(
    ("name", "data", "expected"),
    [
        ("package/package.json", b'{"name":"demo"}', None),
        ("package/package.json", b'{"scripts":{"postinstall":"echo synthetic"}}', "PACKAGED_ARCHIVE_INSTALL"),
        ("../private-member", b"sample", "PACKAGED_ARCHIVE_PATH"),
        ("package/sample.txt", b"a" * 256_000, "PACKAGED_ARCHIVE_LIMIT"),
        ("package/package.json", b'{"dependencies":{"demo":"file:../demo"}}', "PACKAGED_ARCHIVE_DEPENDENCY"),
        ("package/package.json", b"{", "PACKAGED_ARCHIVE_MANIFEST"),
        ("package/setup.py", b"# example", "PACKAGED_ARCHIVE_BUILD"),
    ],
    ids=["manifest", "install", "path", "expansion", "dependency", "malformed", "build"],
)
def test_scan_tar_policy_does_not_claim_full_content_coverage(
    tmp_path: Path, monkeypatch, native_hook_force, name, data, expected
):
    monkeypatch.setenv("HOME", str(tmp_path))
    root = tmp_path / "project"
    manifest = root / ".codex-plugin" / "plugin.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('{"name":"demo","version":"1.0.0","description":"Testing"}')
    bundle = root / "private-name.tgz"
    _bundle(bundle, name, data)
    before = bundle.read_bytes()
    result = scan_plugin(root, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    report = build_json_payload(result)
    rules = {finding["ruleId"] for finding in report["findings"]}
    assert "UNINSPECTED_PACKAGED_ARCHIVE" in rules
    assert report["universal"]["coverage"]["checkCoveragePercent"] < 100
    assert "private-" not in json.dumps(report)
    assert "synthetic" not in json.dumps(report)
    assert not (tmp_path / "private-member").exists()
    assert bundle.read_bytes() == before
    if expected:
        assert expected in rules
        item = next(f for f in report["findings"] if f["ruleId"] == expected)
        assert item["explanation"]["docsUrl"].endswith("#archive-inspection")
        assert "bundled tar archives" in item["explanation"]["summary"]
    else:
        assert any("1 passed structural inspection" in f.description for f in result.findings)
        assert not any(rule.startswith("PACKAGED_ARCHIVE_") for rule in rules)


def test_tar_link_is_flagged_without_following_it(tmp_path, monkeypatch, native_hook_force):
    monkeypatch.setenv("HOME", str(tmp_path))
    root = tmp_path / "project"
    root.mkdir()
    bundle = root / "package.tar.gz"
    with tarfile.open(bundle, "w:gz") as archive:
        link = tarfile.TarInfo("package/entry")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../outside"
        archive.addfile(link)
    coverage = ArchiveCoverage()
    assert exclude_binary(root, bundle, coverage)
    assert "PACKAGED_ARCHIVE_PATH" in {f.rule_id for f in coverage.checks()[0].findings}
    assert not (root / "package").exists()


@pytest.mark.parametrize("suffix", [".tgz", ".bz2", ".xz", ".zst", ".whl"])
def test_additional_archive_suffix_preserves_text_checks(tmp_path, suffix):
    path = tmp_path / ("entry" + suffix)
    path.write_text("ordinary text")
    coverage = ArchiveCoverage()
    assert not exclude_binary(tmp_path, path, coverage)
    assert not coverage.checks()[0].completed


def test_tar_inspection_budget_and_unbound_results(tmp_path, monkeypatch):
    from codex_plugin_scanner.guard import native_archive_inspection as worker

    monkeypatch.setenv("HOME", str(tmp_path))
    root = tmp_path / "project"
    root.mkdir()
    seen = []

    def inspect(path, **kwargs):
        assert not path.is_relative_to(root)
        assert path.read_bytes() == b"fixture"
        seen.append(path)
        return worker.ArchiveInspectionResult("blocked", "tarball_zip_slip", "private-input", "high", "a" * 64)

    monkeypatch.setattr(worker, "inspect_archive_native", inspect)
    coverage = ArchiveCoverage()
    for number in range(12):
        path = root / f"{number}.tar"
        path.write_bytes(b"fixture")
        assert exclude_binary(root, path, coverage)
    (check,) = coverage.checks()
    assert not check.completed and check.message.startswith("12 ")
    assert len(seen) == 4 and not any(path.exists() for path in seen)
    assert [f.rule_id for f in check.findings] == ["UNINSPECTED_PACKAGED_ARCHIVE"]
    assert "private-input" not in str(check)
