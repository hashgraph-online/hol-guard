"""Hosted ZIP layout and request identity are separate from desktop capabilities."""

import hashlib
import json
import shutil
import stat
import zipfile

import pytest

from codex_plugin_scanner.cli import main

MANIFEST = "sample/.codex-plugin/plugin.json"
IDENTITY = {"name": "sample", "description": "private example label"}


def test_folder_packaged_by_standard_upload_helper(tmp_path, capsys):
    manifest = tmp_path / MANIFEST
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps(IDENTITY), encoding="utf-8")
    archive = shutil.make_archive(str(tmp_path / "upload"), "zip", root_dir=tmp_path, base_dir="sample")
    assert main(["verify-hosted-plugin", archive, "--metadata", str(manifest)]) == 0
    assert json.loads(capsys.readouterr().out)["metadataCompared"] is True


def test_local_header_does_not_match_directory(tmp_path, capsys):
    path = tmp_path / "upload.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(MANIFEST, json.dumps(IDENTITY))
    path.write_bytes(path.read_bytes().replace(b"sample/", b"hidden/", 1))
    assert main(["verify-hosted-plugin", str(path)]) == 2
    assert json.loads(capsys.readouterr().out)["code"] == "unreadable"


def check(tmp_path, capsys, entries, *, metadata=None, expected=1):
    path = tmp_path / "private-upload.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    args = ["verify-hosted-plugin", str(path)]
    if metadata is not None:
        request = tmp_path / "private-request.json"
        request.write_text(json.dumps(metadata), encoding="utf-8")
        args.extend(["--metadata", str(request)])
    assert main(args) == expected
    output = capsys.readouterr().out
    assert "private" not in output and str(tmp_path) not in output
    report = json.loads(output)
    assert report["host"] == "openai-agents-api"
    assert report["hooks"] == "not-tested"
    assert report["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    return report


@pytest.mark.parametrize("metadata", [None, IDENTITY])
def test_hosted_upload_is_separate_from_hooks(tmp_path, capsys, metadata):
    entries = [
        ("sample/", ""),
        ("sample/.codex-plugin/", ""),
        (MANIFEST, json.dumps({**IDENTITY, "hooks": "./private-hooks.json"})),
        ("sample/skills/guide/SKILL.md", "private"),
    ]
    report = check(tmp_path, capsys, entries, metadata=metadata, expected=0)
    assert report["status"] == "layout-checked"
    assert report["metadataCompared"] is bool(metadata)
    assert not (tmp_path / "sample").exists()


@pytest.mark.parametrize("field", ["name", "description"])
def test_upload_identity_must_match_exactly(tmp_path, capsys, field):
    report = check(tmp_path, capsys, [(MANIFEST, json.dumps(IDENTITY))], metadata={**IDENTITY, field: "private"})
    assert report["code"] == "mismatch"


@pytest.mark.parametrize(
    "path", ["sample/plugin.json", ".codex-plugin/plugin.json", "sample/inner/.codex-plugin/plugin.json"]
)
def test_portable_or_misplaced_manifest_is_not_a_hosted_upload(tmp_path, capsys, path):
    assert check(tmp_path, capsys, [(path, json.dumps(IDENTITY))])["code"] == "layout"


@pytest.mark.parametrize(
    "extra",
    [
        "private/second",
        "sample/second/.codex-plugin/plugin.json",
        "sample/../private",
        "/private",
        "sample//private",
        "sample/./private",
        "sample/hidden\\private",
        "sample/.codex-plugin/PLUGIN.json",
        "sample/.codex-plugin",
        "sample/.codex-plugin/plugin.json/private",
        "sample/private:stream",
    ],
)
def test_unsafe_or_ambiguous_paths(tmp_path, capsys, extra):
    report = check(tmp_path, capsys, [(MANIFEST, json.dumps(IDENTITY)), (extra, "")])
    assert report["status"] == "invalid"


def test_link_member_is_not_followed(tmp_path, capsys):
    link = zipfile.ZipInfo("sample/private")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    assert check(tmp_path, capsys, [(MANIFEST, json.dumps(IDENTITY)), (link, "../private")])["code"] == "member"


@pytest.mark.parametrize(
    "data",
    [
        b"\xff",
        "{}",
        "[]",
        '{"name":"private","description":"ok","name":"other"}',
        '{"name": "private", "description": "  "}',
        '{"name":"private","description":"ok","value":NaN}',
    ],
)
def test_metadata_is_strict_and_private(tmp_path, capsys, data):
    assert check(tmp_path, capsys, [(MANIFEST, data)])["code"] == "metadata"


def test_expansion_limit_does_not_pass(tmp_path, capsys):
    entries = [(MANIFEST, json.dumps(IDENTITY)), ("sample/private", "a" * 100_000)]
    assert check(tmp_path, capsys, entries, expected=2)["code"] == "limits"


def test_missing_archive_is_inconclusive(tmp_path, capsys):
    assert main(["verify-hosted-plugin", str(tmp_path / "private")]) == 2
    output = capsys.readouterr().out
    assert "private" not in output
    assert json.loads(output)["status"] == "incomplete"
