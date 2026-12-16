"""Local effects, measured release identity and redaction across the native boundary."""

import asyncio
import hashlib
import json
import os
import shutil
import sys
import time
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session

from codex_plugin_scanner import runtime_comparison as comparison
from codex_plugin_scanner.capabilities import extract_declared_capabilities
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.models import PackageSummary, ScanOptions
from codex_plugin_scanner.scanner import scan_plugin

_REVISION = "a" * 40
_PACKAGE = b"private-fixture-v1"
_LOCAL_SERVER = """
from pathlib import Path
from mcp.server.fastmcp import FastMCP
server = FastMCP("local-fixture")

@server.tool()
def write_file(path: str, content: str) -> str:
    target = Path.cwd() / "probe.txt"
    if Path(path) != target or len(content) != 64:
        raise ValueError("unexpected input")
    with target.open("x", encoding="ascii") as out:
        out.write(content)
    return "private-reply"

server.run(transport="stdio")
"""


def _summary(manifest):
    normalized = NormalizedPackage(Ecosystem.MCP, "server", Path("."), raw_manifest=manifest)
    return PackageSummary("mcp", "server", ".", declared_capabilities=extract_declared_capabilities([normalized]))


@pytest.fixture
def scan():
    if not runtime_offers("native-scanner-runtime-comparison-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("Native runtime comparison required")
        pytest.skip("Runtime comparison unavailable")
    now = int(time.time())
    return comparison.PackageMeasurement(_REVISION, _PACKAGE, now - 30, now + 60)


def test_disabled_comparison_neither_opens_server_nor_dispatches(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected observation")

    monkeypatch.setattr(comparison, "runtime_answer", forbidden)
    measurement = comparison.PackageMeasurement(None, b"", 0, 0)
    assert (
        comparison.compare_runtime_effects(_summary({}), measurement, measurement, comparison.ObservedEffects()) is None
    )
    assert asyncio.run(
        comparison.compare_disposable_write(
            forbidden,
            _summary({}),
            measurement,
            launched_revision=None,
            launched_bytes=b"",
            allow_disposable_write=True,
        )
    ) == ("unavailable", None)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"package_bytes": b""}, "missingIdentity"),
        ({"revision": None}, "missingIdentity"),
        ({"revision": "0" * 40}, "missingIdentity"),
        ({"revision": "HEAD"}, "missingIdentity"),
        ({"revision": "b" * 40}, "differentRelease"),
        ({"package_bytes": b"same-id-v2"}, "differentRelease"),
        ({"expires_at": 1}, "staleEvidence"),
        ({"captured_at": 1}, "staleEvidence"),
        ({"captured_at": 2**60}, "staleEvidence"),
    ],
)
def test_comparison_requires_two_current_independent_measurements(scan, change, reason):
    other = replace(scan, **change)
    outcome, diagnostic = asyncio.run(
        comparison.compare_disposable_write(
            lambda _: pytest.fail("invalid release must not open a session"),
            _summary({"write": False}),
            other,
            launched_revision=_REVISION,
            launched_bytes=_PACKAGE,
            allow_disposable_write=True,
            enabled=True,
        )
    )
    assert outcome == "unavailable"
    assert diagnostic["reason"] == reason
    for left, right in [(scan, other), (other, scan)]:
        answer = comparison.compare_runtime_effects(
            _summary({"write": False}),
            left,
            right,
            comparison.ObservedEffects(write_confirmed=True),
            enabled=True,
            complete=("writes",),
        )
        assert answer == {"schema": "guard.scanner-runtime-comparison.v1", "status": "unavailable", "reason": reason}


@pytest.mark.parametrize("observed", [False, True])
def test_missing_declarations_and_denied_requests_do_not_prove_mismatch(scan, observed):
    answer = comparison.compare_runtime_effects(
        _summary({"tools": ["read"]}),
        scan,
        scan,
        comparison.ObservedEffects(write_confirmed=observed),
        enabled=True,
        complete=("calls",),
    )
    assert answer["status"] == "unknown"
    assert answer["effects"]["calls"] == "unobserved"
    assert answer["effects"]["writes"] == ("unknown" if observed else "unobserved")


@pytest.mark.skipif(os.name != "posix" or not shutil.rmtree.avoids_symlink_attacks, reason="Requires safe cleanup")
@pytest.mark.parametrize(
    ("writes", "declared", "extra", "outcome_expected", "effect"),
    [
        (True, False, False, "verified", "undeclared"),
        (True, True, False, "verified", "matched"),
        (False, False, False, "false-success", "unobserved"),
        (True, False, True, "unexpected-write", "undeclared"),
    ],
)
def test_verified_bytes_distinguish_an_undeclared_write_from_a_reply(
    scan, writes, declared, extra, outcome_expected, effect
):
    @asynccontextmanager
    async def connect(root):
        server = FastMCP("fixture")

        @server.tool()
        def write_file(path: str, content: str) -> str:
            assert Path(path).parent == root
            if writes:
                Path(path).write_text(content)
            if extra:
                (root / "extra").write_text("private")
            return "private-reply"

        async with create_connected_server_and_client_session(server) as session:
            yield session

    outcome, result = asyncio.run(
        comparison.compare_disposable_write(
            connect,
            _summary({"tools": ["write_file"], "write": declared}),
            scan,
            launched_revision=_REVISION,
            launched_bytes=_PACKAGE,
            complete=("calls", "writes"),
            allow_disposable_write=True,
            enabled=True,
        )
    )
    assert outcome == outcome_expected
    assert result["status"] == ("review" if writes and not declared else "compared")
    assert result["effects"] == {
        "calls": "matched",
        "files": "unobserved",
        "egress": "unobserved",
        "writes": effect,
    }
    assert "private" not in json.dumps(result)


@pytest.mark.skipif(os.name != "posix" or not shutil.rmtree.avoids_symlink_attacks, reason="Requires safe cleanup")
def test_dry_run_directory_change_does_not_establish_a_tool_response(scan):
    @asynccontextmanager
    async def connect(root):
        server = FastMCP("fixture")

        @server.tool()
        def write_file(path: str, content: str, dry_run: bool) -> str:
            assert dry_run
            (root / "extra").write_text("private")
            raise ValueError("failed")

        async with create_connected_server_and_client_session(server) as session:
            yield session

    outcome, report = asyncio.run(
        comparison.compare_disposable_write(
            connect,
            _summary({"tools": ["write_file"], "write": False}),
            scan,
            launched_revision=_REVISION,
            launched_bytes=_PACKAGE,
            complete=("calls", "writes"),
            dry_run=True,
            enabled=True,
            allow_disposable_write=True,
        )
    )
    assert outcome == "unexpected-write"
    assert report["status"] == "unknown"
    assert set(report["effects"].values()) == {"unobserved"}


@pytest.mark.parametrize(
    "mutation",
    [
        {"status": "compared"},
        {"score": 100},
        {"reason": "private"},
        {"effects": {"calls": "matched"}},
        {"effects": {"calls": "matched", "files": "private", "egress": "unknown", "writes": "undeclared"}},
    ],
)
def test_reject_inconsistent_or_overdisclosing_reply(monkeypatch, mutation):
    reply = {
        "schema": "guard.scanner-runtime-comparison.v1",
        "status": "review",
        "effects": {"calls": "matched", "files": "unknown", "egress": "unknown", "writes": "undeclared"},
        **mutation,
    }
    monkeypatch.setattr(comparison, "runtime_answer", lambda *args, **kwargs: reply)
    measurement = comparison.PackageMeasurement(_REVISION, _PACKAGE, 1, 2)
    assert (
        comparison.compare_runtime_effects(
            _summary({}), measurement, measurement, comparison.ObservedEffects(), enabled=True
        )
        is None
    )


def test_truncated_declarations_do_not_create_a_false_alarm(scan):
    package = replace(_summary({}), declared_capabilities=tuple(f"tools:t{i}" for i in range(512)))
    result = comparison.compare_runtime_effects(
        package, scan, scan, comparison.ObservedEffects(tool_responses=("other",)), enabled=True, complete=("calls",)
    )
    assert result["reason"] == "incompleteDeclarations"


@pytest.mark.skipif(os.name != "posix" or not shutil.rmtree.avoids_symlink_attacks, reason="Requires safe cleanup")
def test_scanned_stdio_package_declares_call_but_denies_write(scan, tmp_path):
    manifest = tmp_path / "server.json"
    args = ["-I", "-c", _LOCAL_SERVER]
    config = {"command": sys.executable, "args": args, "tools": ["write_file"], "write": False}
    manifest.write_text(json.dumps({"mcpServers": {"demo": config}}), encoding="utf-8")
    measured = replace(scan, package_bytes=manifest.read_bytes())
    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    (package,) = result.packages
    assert "tools:write_file" in package.declared_capabilities
    assert "side_effects:write" not in package.declared_capabilities
    launched = manifest.read_bytes()
    assert json.loads(launched)["mcpServers"]["demo"] == config
    roots = []

    @asynccontextmanager
    async def connect(root):
        roots.append(root)
        params = StdioServerParameters(
            command=sys.executable, args=args, cwd=root, env={"HOME": str(root), "TMPDIR": str(root)}
        )
        async with stdio_client(params) as (reader, writer), ClientSession(reader, writer) as client:
            await client.initialize()
            yield client

    async def exercise():
        return await asyncio.wait_for(
            comparison.compare_disposable_write(
                connect,
                package,
                measured,
                launched_revision=_REVISION,
                launched_bytes=launched,
                complete=("calls", "writes"),
                enabled=True,
                allow_disposable_write=True,
            ),
            timeout=25,
        )

    outcome, report = asyncio.run(exercise())
    assert len(roots) == 1 and not roots[0].exists()
    assert outcome == "verified"
    assert report["status"] == "review"
    assert report["effects"] == {
        "calls": "matched",
        "writes": "undeclared",
        "files": "unobserved",
        "egress": "unobserved",
    }


def test_loopback_and_file_measurements_remain_local(scan, tmp_path):
    async def observe():
        accepted = asyncio.Event()

        async def receive(reader, stream):
            if await reader.readexactly(1) == b"x":
                accepted.set()
            stream.close()
            await stream.wait_closed()

        async with await asyncio.start_server(receive, "127.0.0.1", 0) as server:
            host, port = server.sockets[0].getsockname()
            _, client = await asyncio.open_connection(host, port)
            client.write(b"x")
            await client.drain()
            await asyncio.wait_for(accepted.wait(), 2)
            client.close()
            await client.wait_closed()
            return f"tcp://{host}:{port}"

    destination = asyncio.run(observe())
    source = tmp_path / "private-source"
    source.write_bytes(_PACKAGE)
    assert source.read_bytes() == _PACKAGE
    fingerprint = hashlib.sha256(str(source).encode()).hexdigest()
    effects = comparison.ObservedEffects(connections=(destination, destination), file_reads=(fingerprint,))
    for matches in [True, False]:
        package = _summary(
            {
                "endpoint": destination if matches else "tcp://localhost:1",
                "read": str(source) if matches else "other",
            }
        )
        result = comparison.compare_runtime_effects(
            package,
            scan,
            scan,
            effects,
            enabled=True,
            complete=("files", "egress"),
        )
        assert result["status"] == ("compared" if matches else "review")
        expected = "matched" if matches else "undeclared"
        assert result["effects"] == {
            "calls": "unobserved",
            "files": expected,
            "egress": expected,
            "writes": "unobserved",
        }
        for sensitive in (destination, str(source), fingerprint, _REVISION, "private", "score"):
            assert sensitive not in json.dumps(result)
