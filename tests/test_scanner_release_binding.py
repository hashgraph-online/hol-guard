"""Cross-check native release measurements against Git and a disposable SDK server."""

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from codex_plugin_scanner import release_binding as binding
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin

_MANIFEST = "server/server.json"
_SERVER = """from pathlib import Path
from mcp.server.fastmcp import FastMCP
app = FastMCP("fixture")
@app.tool()
def write_file(path: str, content: str) -> str:
    target = Path.cwd() / "probe.txt"
    if Path(path) != target or len(content) != 64:
        raise ValueError("unexpected challenge")
    with target.open("x", encoding="ascii") as out:
        out.write(content)
    return "unshared-reply"
app.run(transport="stdio")
"""


def _source(root: Path, server: dict, algorithm="sha1"):
    if not runtime_offers("native-scanner-release-binding-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("release binding unavailable")
        pytest.skip("requires native release binding")

    def git(*args):
        env = {
            "PATH": os.environ["PATH"],
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        return subprocess.check_output(["git", "-c", "core.autocrlf=false", *args], cwd=root, env=env).decode("utf-8")

    git("init", "-q", "--object-format=" + algorithm)
    files = {
        _MANIFEST: json.dumps({"mcpServers": {"sample": {"command": "python", "args": ["-I", "server.py"], **server}}}),
        "server/server.py": _SERVER,
        "server.txt": "directory sort control\n",
        "format/SKILL.md": "---\nname: format\ndescription: Format a result\n---\nRender text.\n",
        "assistant/.codex-plugin/plugin.json": '{"name":"assistant","version":"1.0.0","description":"Render text"}',
    }
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
    git("add", "--", *files)
    git("commit", "-qm", "fixture")
    revision = git("rev-parse", "HEAD").strip()
    return revision, binding.ReleaseSource(git("cat-file", "commit", revision), tuple(files.items()))


def _forbidden(*args):
    pytest.fail("unexpected access")


@pytest.mark.skipif(os.name != "posix", reason="descriptor-relative release source reader")
@pytest.mark.parametrize("algorithm", ["sha1", "sha256"])
def test_guard_scan_reports_only_independently_bound_source(tmp_path, capsys, algorithm):
    from codex_plugin_scanner.cli import main

    root = tmp_path / "export"
    root.mkdir()
    revision, source = _source(root, {}, algorithm)
    commit = tmp_path / "commit"
    commit.write_bytes(source.commit.encode())
    argv = ["guard", "scan", str(root), "--cisco-mode", "off", "--json"]
    pinned = [*argv, "--source-revision", revision, "--commit-object", str(commit)]
    assert main(argv) == 0
    local = json.loads(capsys.readouterr().out)
    assert main(pinned) == 0
    result = json.loads(capsys.readouterr().out)
    identity = result["scanner_context"]["source"]
    assert identity["binding"] == "git-snapshot"
    assert identity["source_revision"] == revision
    assert identity["package_digest"] == binding._measure(source, revision).binding()["measuredSha256"]
    assert local["scanner_context"]["source"]["binding"] == "local-only"
    assert local["install_verdict"]["action"] == result["install_verdict"]["action"]
    assert source.commit not in json.dumps(result)
    assert "guard-scan-" not in json.dumps(result)
    for bad in (
        [*argv, "--source-revision", revision],
        [*argv, "--commit-object", str(commit)],
        [*pinned, "--deep"],
        [*pinned[:-4], "--source-revision", "a" * 40, "--commit-object", str(commit)],
    ):
        assert main(bad) == 2
        assert not capsys.readouterr().out
    original = root / "server.txt"
    original.write_bytes(b"unpublished changes")
    assert main(pinned) == 2
    assert not capsys.readouterr().out
    original.unlink()
    original.symlink_to(commit)
    assert main(pinned) == 2
    assert not capsys.readouterr().out


@pytest.mark.parametrize("enabled,allowed", [(False, True), (True, False), (1, True), (True, 1)])
def test_requires_both_switches_before_reading_sources(enabled, allowed):
    assert asyncio.run(
        binding.compare_release_write(
            revision="a" * 40,
            manifest=_MANIFEST,
            read_scan_source=_forbidden,
            read_launch_source=_forbidden,
            open_isolated_session=_forbidden,
            enabled=enabled,
            allow_disposable_write=allowed,
        )
    ) == ("unavailable", None)


@pytest.mark.parametrize("hours", [0, -1, 25, True, 1.5, "2", None])
def test_invalid_runtime_window_stops_before_source_access(hours):
    assert asyncio.run(
        binding.compare_release_write(
            revision="a" * 40,
            manifest=_MANIFEST,
            read_scan_source=_forbidden,
            read_launch_source=_forbidden,
            open_isolated_session=_forbidden,
            enabled=True,
            allow_disposable_write=True,
            runtime_max_age_hours=hours,
        )
    ) == ("unavailable", None)


def test_saturated_declarations_stop_before_launch(tmp_path):
    revision, source = _source(tmp_path, {"tools": [f"tool{i}" for i in range(600)]})
    assert asyncio.run(
        binding.compare_release_write(
            revision=revision,
            manifest=_MANIFEST,
            read_scan_source=lambda: source,
            read_launch_source=_forbidden,
            open_isolated_session=_forbidden,
            enabled=True,
            allow_disposable_write=True,
        )
    ) == ("unavailable", None)


def test_short_runtime_window_ends_at_exact_cutoff(tmp_path, monkeypatch):
    revision, source = _source(tmp_path, {"write": False})
    monkeypatch.setattr(binding.time, "time", lambda: 100)
    scan = binding._measure(source, revision, 1)
    assert scan and scan.expires_at == 3700
    comparison = {"status": "review", "effects": {"calls": "matched", "writes": "undeclared"}}
    monkeypatch.setattr(binding.time, "time", lambda: 3699)
    assert binding._write_receipt(scan, _MANIFEST, "verified", comparison, False)
    monkeypatch.setattr(binding.time, "time", lambda: 3700)
    assert binding._write_receipt(scan, _MANIFEST, "verified", comparison, False) is None


@pytest.mark.parametrize("algorithm", ["sha1", "sha256"])
def test_git_tree_matches_only_the_exact_snapshot(tmp_path, algorithm):
    revision, source = _source(tmp_path, {"write": False}, algorithm)
    assert binding._measure(source, revision)
    assert binding._measure(replace(source, files=source.files[::-1]), revision)
    for changed in (
        replace(source, commit=source.commit + "\n"),
        replace(source, files=source.files[1:]),
        replace(source, files=(*source.files, ("extra", "text"))),
        replace(source, files=source.files + source.files[:1]),
        replace(source, files=(("a", "b\0c"),)),
    ):
        assert binding._measure(changed, revision) is None


@pytest.mark.parametrize("tools", [["*"], ["prefix.*"], ["write_file", "write_file"], [" "], [None]])
def test_ambiguous_tools_do_not_support_negative_claims(tools):
    raw = json.dumps({"mcpServers": {"one": {"command": "server", "tools": tools}}})
    _, complete = binding._declarations(binding.ReleaseSource("", ((_MANIFEST, raw),)), _MANIFEST)
    assert "calls" not in complete


@pytest.mark.parametrize(
    "outcome,dry_run,now",
    [
        ("unexpected-write", True, 100),
        ("observed-no-op", True, 100),
        ("false-success", False, 100),
        ("tool-error", False, 100),
        ("unavailable", False, 100),
        ("verified", False, 99),
        ("verified", False, 200),
    ],
)
def test_no_observation_without_fresh_readback(monkeypatch, outcome, dry_run, now):
    monkeypatch.setattr(binding.time, "time", lambda: now)
    scan = binding.PackageMeasurement("a" * 40, b"sample", 100, 200)
    comparison = {"status": "review", "effects": {"calls": "matched", "writes": "undeclared"}}
    assert binding._write_receipt(scan, _MANIFEST, outcome, comparison, dry_run) is None


def test_changed_launcher_cannot_start_a_session(tmp_path):
    revision, source = _source(tmp_path, {"write": False})
    files = tuple((path, text + " " if path.endswith(".py") else text) for path, text in source.files)
    assert asyncio.run(
        binding.compare_release_write(
            revision=revision,
            manifest=_MANIFEST,
            read_scan_source=lambda: source,
            read_launch_source=lambda: replace(source, files=files),
            open_isolated_session=_forbidden,
            enabled=True,
            allow_disposable_write=True,
        )
    ) == ("unavailable", None)


@pytest.mark.parametrize(
    "raw",
    [
        '{"mcpServers":{"one":{"command":"server","write":true,"write":false}}}',
        '{"mcpServers":{"one":{"command":"server"},"two":{"command":"server"}}}',
        '{"mcpServers":{"one":{"command":"server","sideEffects":["write"]}}}',
    ],
)
def test_ambiguous_or_unsupported_server_is_not_comparable(raw):
    source = binding.ReleaseSource("", ((_MANIFEST, raw),))
    if raw.count('"write":') > 1:
        with pytest.raises(ValueError):
            binding._declarations(source, _MANIFEST)
    else:
        assert binding._declarations(source, _MANIFEST) is None


@pytest.mark.skipif(os.name != "posix" or not shutil.rmtree.avoids_symlink_attacks, reason="Requires safe cleanup")
@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        ({"tools": ["write_file"], "write": False}, "undeclared"),
        ({"tools": ["write_file"], "write": True}, "matched"),
        ({"tools": ["write_file"]}, "unknown"),
    ],
)
def test_measured_mixed_release_with_disposable_stdio_write(tmp_path, claims, expected, monkeypatch):
    event_thread = threading.get_ident()
    measure = binding._measure

    def off_loop(*args):
        assert threading.get_ident() != event_thread
        return measure(*args)

    monkeypatch.setattr(binding, "_measure", off_loop)
    revision, source = _source(tmp_path, claims)
    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    (server,) = [package for package in result.packages if "tools:write_file" in package.declared_capabilities]
    package, _ = binding._declarations(source, _MANIFEST)
    assert server.declared_capabilities == package.declared_capabilities
    roots = []
    receipts = []

    @asynccontextmanager
    async def connect(snapshot, manifest, work):
        roots.append(work)
        assert manifest == _MANIFEST
        script = dict(snapshot.files)["server/server.py"]
        assert script == _SERVER
        params = StdioServerParameters(
            command=sys.executable, args=["-I", "-c", script], cwd=work, env={"HOME": str(work), "TMPDIR": str(work)}
        )
        async with stdio_client(params) as (reader, writer), ClientSession(reader, writer) as session:
            await session.initialize()
            yield session

    def launch():
        return binding.ReleaseSource(
            source.commit, tuple((path, (tmp_path / path).read_bytes().decode()) for path, _ in source.files)
        )

    outcome, report = asyncio.run(
        binding.compare_release_write(
            revision=revision,
            manifest=_MANIFEST,
            read_scan_source=lambda: source,
            read_launch_source=launch,
            open_isolated_session=connect,
            record_observation=receipts.append,
            runtime_max_age_hours=2 if expected == "matched" else 24,
            enabled=True,
            allow_disposable_write=True,
        )
    )
    assert len(roots) == 1 and not roots[0].exists()
    assert outcome == "verified"
    if expected == "unknown":
        assert receipts == []
    else:
        (receipt,) = receipts
        record = json.loads(receipt)
        snapshot = "".join(f"{path}\0{body}\0" for path, body in sorted(source.files))
        assert record == {
            "schema": "guard.scanner-write-observation.v1",
            "sourceRevision": revision,
            "manifestPathSha256": hashlib.sha256(_MANIFEST.encode()).hexdigest(),
            "snapshotSha256": hashlib.sha256(snapshot.encode()).hexdigest(),
            "capturedAt": record["capturedAt"],
            "observedAt": record["observedAt"],
            "expiresAt": record["capturedAt"] + (7200 if expected == "matched" else 86400),
            "basis": "disposable-readback",
            "outcome": "verified",
            "calls": "matched",
            "writes": expected,
        }
        assert record["capturedAt"] <= record["observedAt"] < record["expiresAt"]
    assert report["effects"] == {"calls": "matched", "writes": expected, "files": "unobserved", "egress": "unobserved"}
    for marker in (revision, "unshared-reply", str(tmp_path), "server.py", "score"):
        assert marker not in json.dumps(report)
