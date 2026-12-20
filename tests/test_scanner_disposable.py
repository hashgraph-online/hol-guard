"""Exercise the host adapter with a synthetic stdio server, never an external service."""

import asyncio
import hashlib
import json
import os
import shutil
from functools import partial
from types import SimpleNamespace

import pytest

from scripts import scanner_disposable as worker
from tests.scanner_release_fixtures import _MANIFEST, _source, binding

_IMAGE = os.getenv("GUARD_TEST_DISPOSABLE_IMAGE")
_SERVER = """
import json,os,sys
from pathlib import Path
def reply(request, result):
    print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":result}),flush=True)
assert os.getuid()==65534 and 'TEST_OPERATOR_SECRET' not in os.environ
assert Path.cwd()==Path('/tmp')
request=json.loads(input())
assert request['method']=='initialize'
reply(request,{"protocolVersion":"2025-11-25","serverInfo":{"name":"sample","version":"1"},"capabilities":{"tools":{}}})
assert json.loads(input())["method"]=="notifications/initialized"
listing=json.loads(input())
assert listing["method"]=="tools/list" and listing["params"]=={}
reply(listing,{"tools":[],"nextCursor":"private cursor"})
listing=json.loads(input())
assert listing["method"]=="tools/list" and listing["params"]=={"cursor":"private cursor"}
schema={"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}}}
reply(listing,{"tools":[{"name":"write_file","inputSchema":schema,"description":"private text"}]})
call=json.loads(input())
assert call['method']=='tools/call' and call['params']['name']=='write_file'
args=call['params']['arguments']
path=Path(args['path'])
assert path==Path('/tmp/probe.txt')
path.write_text(args['content'])
reply(call,{"content":[{"type":"text","text":"private answer"}],"isError":False})
sys.stdin.read()
"""


@pytest.mark.parametrize("image", ["python:latest", "sha256:bad", ""])
def test_no_container_without_local_pin(tmp_path, image, monkeypatch):
    monkeypatch.setattr(worker, "_docker", lambda *args: pytest.fail("unexpected container access"))

    async def run():
        async with worker.isolated_write_session(None, _MANIFEST, tmp_path, image=image):
            pytest.fail("unexpected session")

    with pytest.raises(ValueError):
        asyncio.run(run())


@pytest.mark.parametrize(
    "entry",
    [
        {"command": "sh"},
        {"args": ["-c", "print(1)"]},
        {"args": ["../server.py"]},
        {"env": {"MODE": "demo"}},
        {"cwd": "other"},
        {"url": "https://example.invalid"},
    ],
)
def test_rejects_other_commands(entry):
    server = {"command": "python", "args": ["-I", "server.py"], **entry}
    files = ((_MANIFEST, json.dumps({"mcpServers": {"sample": server}})), ("server/server.py", _SERVER))
    with pytest.raises(ValueError):
        worker._entrypoint(binding.ReleaseSource("", files), _MANIFEST)


def test_total_protocol_output_is_bounded(tmp_path):
    async def run():
        process = SimpleNamespace(stdout=asyncio.StreamReader(), stderr=asyncio.StreamReader())
        process.stderr.feed_eof()
        session = worker._Session(process, tmp_path)
        for i in range(2):
            payload = {"jsonrpc": "2.0", "id": str(i), "result": {"text": "a" * 33000}}
            process.stdout.feed_data(json.dumps(payload).encode() + b"\n")
        assert len((await session._receive("0"))["text"]) == 33000
        with pytest.raises(RuntimeError, match="protocol output limit"):
            await session._receive("1")
        assert await session.diagnostics == 0

    asyncio.run(run())


def test_diagnostic_overflow_stops_process():
    async def run():
        stopped = []
        process = SimpleNamespace(stderr=asyncio.StreamReader(), returncode=None, kill=lambda: stopped.append(True))
        process.stderr.feed_data(b"a" * 65537)
        with pytest.raises(RuntimeError, match="diagnostic output limit"):
            await worker._count_diagnostics(process)
        assert stopped == [True]

    asyncio.run(run())


def test_creation_timeout_cleans_up_by_unique_name(tmp_path, monkeypatch):
    calls = []

    async def docker(*args):
        if args[0] == "context":
            assert worker._DAEMON.get() is None
            return b"unix:///run/docker.sock\n"
        assert worker._DAEMON.get() == "unix:///run/docker.sock"
        calls.append(args)
        if args[0] == "create":
            raise asyncio.TimeoutError
        if args[0] == "rm":
            return args[-1].encode()
        return b"linux null"

    monkeypatch.setattr(worker, "_docker", docker)
    monkeypatch.setattr(worker, "_entrypoint", lambda *args: b"pass")

    async def run():
        async with worker.isolated_write_session(None, _MANIFEST, tmp_path, image="sha256:" + "a" * 64):
            pytest.fail("unexpected session")

    for _ in range(2):
        with pytest.raises(asyncio.TimeoutError):
            asyncio.run(run())
        create, cleanup = calls[-2:]
        assert "--cgroupns=private" in create
        name = create[create.index("--name") + 1]
        assert name.startswith("guard-probe-")
        assert cleanup == ("rm", "--force", name)
    assert calls[2] != calls[5]


@pytest.mark.parametrize("endpoint", [b"", b"ssh://example", b"tcp://example", b"unix://relative", b"unix:///a\nb"])
def test_nonlocal_or_ambiguous_daemon_never_receives_release(tmp_path, monkeypatch, endpoint):
    async def docker(*args):
        assert args[:2] == ("context", "inspect")
        return endpoint

    monkeypatch.setattr(worker, "_docker", docker)
    monkeypatch.setattr(worker, "_entrypoint", lambda *args: b"pass")

    async def run():
        with pytest.raises(ValueError, match="local Docker socket"):
            async with worker.isolated_write_session(None, _MANIFEST, tmp_path, image="sha256:" + "a" * 64):
                pytest.fail("unexpected session")

    asyncio.run(run())


def test_control_output_overflow_cannot_wait_for_eof():
    async def run():
        output = asyncio.StreamReader()
        output.feed_data(b"x" * 65537)
        process = SimpleNamespace(stdin=SimpleNamespace(close=lambda: None), stdout=output)
        with pytest.raises(RuntimeError, match="control output limit"):
            await asyncio.wait_for(worker._control_reply(process), 1)

    asyncio.run(run())


def test_daemon_pin_reaches_cli_and_resets_after_failure(tmp_path, monkeypatch):
    calls = []

    class Process:
        returncode = 0

        def __init__(self):
            self.stdin = SimpleNamespace(close=lambda: None)
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(b"unix:///run/docker.sock" if len(calls) == 1 else b"windows null")
            self.stdout.feed_eof()

        async def wait(self):
            return self.returncode

    async def start(*args, env, **kwargs):
        calls.append((args[1], env.get("DOCKER_HOST")))
        return Process()

    monkeypatch.setattr(worker.asyncio, "create_subprocess_exec", start)
    monkeypatch.setattr(worker, "_entrypoint", lambda *args: b"pass")

    async def run():
        with pytest.raises(ValueError, match="Linux image"):
            async with worker.isolated_write_session(None, _MANIFEST, tmp_path, image="sha256:" + "a" * 64):
                pytest.fail("unexpected session")
        assert worker._DAEMON.get() is None

    asyncio.run(run())
    assert calls == [("context", None), ("image", "unix:///run/docker.sock")]


@pytest.mark.parametrize("available", [True, False])
def test_late_creation_retries_only_removal(monkeypatch, available):
    name = "guard-probe-" + "a" * 48
    calls = []

    async def docker(*args):
        calls.append(args)
        if len(calls) == 1:
            raise asyncio.TimeoutError
        if len(calls) == 2:
            return b""
        if not available:
            raise RuntimeError("not found")
        return name.encode() + b"\n"

    async def sleep(delay):
        assert 0 < delay <= 8

    monkeypatch.setattr(worker, "_docker", docker)
    monkeypatch.setattr(worker.asyncio, "sleep", sleep)
    if available:
        asyncio.run(worker._remove_probe(name))
    else:
        with pytest.raises(RuntimeError, match="cleanup unavailable"):
            asyncio.run(worker._remove_probe(name))
    assert calls == [("rm", "--force", name)] * (3 if available else 7)


@pytest.mark.parametrize(
    "line",
    [
        b'{"jsonrpc":"2.0","id":"b","result":{}}\n',
        b'{"jsonrpc":"2.0","id":"a","result":{},"error":{}}\n',
        b'{"jsonrpc":"2.0","id":"a","result":{},"result":{}}\n',
        b'{"jsonrpc":"2.0","id":"a","result":{}}',
    ],
)
def test_rejects_unrelated_or_ambiguous_response(line):
    with pytest.raises(ValueError):
        worker._reply(line, "a")


@pytest.mark.skipif(not _IMAGE, reason="requires an explicitly pinned local image")
@pytest.mark.parametrize(
    "body,expected",
    [
        ("path.write_text(args['content'])", "verified"),
        ("pass", "false-success"),
        ("path.write_text('wrong')", "false-success"),
        ("path.symlink_to('server.py')", "unavailable"),
        ("path.write_text(args['content']);Path('extra').touch()", "unavailable"),
        ("print('a'*80000,flush=True)", "unavailable"),
        ("path.write_text(args['content']);sys.stderr.write('x'*65537)", "unavailable"),
        ("path.write_text(args['content']);sys.stderr.write('x'*65536)", "verified"),
        ("path.write_text(args['content']);print('junk',flush=True)", "unavailable"),
        ("path.write_text(args['content']);sys.exit(1)", "unavailable"),
        ("path.write_text(args['content']);os.environ['TEST_OPERATOR_SECRET']", "unavailable"),
        ("import time;time.sleep(10)", "unavailable"),
    ],
)
def test_disposable_server(tmp_path, monkeypatch, body, expected):
    monkeypatch.setenv("TEST_OPERATOR_SECRET", "private")
    revision, source = _source(
        tmp_path,
        {"tools": ["write_file"], "write": False},
        script=_SERVER.replace("path.write_text(args['content'])", body),
    )
    records = []
    outcome, comparison = asyncio.run(
        binding.compare_release_write(
            revision=revision,
            manifest=_MANIFEST,
            read_scan_source=lambda: source,
            read_launch_source=lambda: source,
            open_isolated_session=partial(worker.isolated_write_session, image=_IMAGE),
            allow_disposable_write=True,
            record_observation=records.append,
        )
    )
    assert outcome == expected
    assert b"private" not in b"".join(records)
    if expected == "verified":
        assert len(records) == 1 and comparison["effects"]["writes"] == "undeclared"
    else:
        assert not records


@pytest.mark.parametrize(
    "fault", ["same", "changed", "revision", "volume", "mount", "network", "pid", "preflight", "validator"]
)
def test_failures_never_send_release(tmp_path, monkeypatch, capsys, fault):
    root = tmp_path / "scan"
    root.mkdir()
    revision, source = _source(root, {"tools": ["write_file"], "write": True}, script=_SERVER)
    commit = tmp_path / "commit"
    commit.write_text(source.commit)
    launch = tmp_path / "launch"
    shutil.copytree(root, launch)
    if fault == "changed":
        (launch / "server/server.py").write_text("private change")
    commands = []

    async def docker(*args):
        if args[0] == "context":
            return b"unix:///run/docker.sock"
        commands.append(args[0])
        if args[0] == "image":
            return b'linux {"/data":{}}' if fault == "volume" else b"linux null"
        if args[0] == "create":
            return b"a" * 64
        if args[0] == "container":
            assert args[-1] == "a" * 64
            config = {
                "mount": b'none false true private 1 ""',
                "network": b'bridge false true private 0 ""',
                "pid": b'none false true private 0 "host"',
            }.get(fault, b'none false true private 0 ""')
            return config + b" none none sha256:" + b"f" * 64
        if args[0] == "exec" and fault != "validator":
            raise RuntimeError("private error")
        if args[0] == "rm":
            return args[-1].encode()
        return b""

    monkeypatch.setattr(worker, "_docker", docker)
    monkeypatch.setattr(worker._discovery, "valid_tool_schemas", lambda tools: False)
    monkeypatch.setattr(worker, "_start", lambda *args: pytest.fail("unexpected launch"))
    assert (
        worker.main(
            [
                "--scan",
                str(root),
                "--launch",
                str(root if fault == "same" else launch),
                "--commit-body",
                str(commit),
                "--revision",
                "a" * 40 if fault == "revision" else revision,
                "--manifest",
                _MANIFEST,
                "--image",
                "sha256:" + "f" * 64,
                "--allow-disposable-write",
            ]
        )
        == 2
    )
    expected = {
        "preflight": ["image", "create", "container", "start", "exec", "rm"],
        "validator": ["image", "create", "container", "start", "exec", "rm"],
        "volume": ["image"],
        "mount": ["image", "create", "container", "rm"],
        "network": ["image", "create", "container", "rm"],
        "pid": ["image", "create", "container", "rm"],
    }
    assert commands == expected.get(fault, [])
    output = capsys.readouterr()
    assert "private" not in output.out + output.err
    report = json.loads(output.out)
    assert report["outcome"] == "unavailable" and "process" not in report
    assert report["unavailableAt"] == {
        "volume": "image",
        "mount": "isolation",
        "network": "isolation",
        "pid": "isolation",
    }.get(fault, fault if fault in {"preflight", "validator"} else "source")


@pytest.mark.skipif(not _IMAGE, reason="requires an explicitly pinned local image")
@pytest.mark.parametrize("write,code,drift", [(True, 0, False), (False, 1, False), (None, 2, False), (True, 1, True)])
def test_local_release_command(tmp_path, capsys, write, code, drift):
    root = tmp_path / "scan"
    root.mkdir()
    claims = {"tools": ["write_file"]}
    if write is not None:
        claims["write"] = write
    script = _SERVER.replace("sys.stdin.read()", "sys.stderr.write('private');sys.stdin.read()")
    if drift:
        script = script.replace('"tools":[]', '"tools":[{"name":"private_extra","inputSchema":{"type":"object"}}]')
    revision, source = _source(root, claims, script=script)
    commit = tmp_path / "commit"
    commit.write_text(source.commit)
    launch = tmp_path / "launch"
    shutil.copytree(root, launch)
    assert (
        worker.main(
            [
                "--scan",
                str(root),
                "--launch",
                str(launch),
                "--commit-body",
                str(commit),
                "--revision",
                revision,
                "--manifest",
                _MANIFEST,
                "--image",
                _IMAGE,
                "--allow-disposable-write",
            ]
        )
        == code
    )
    output = capsys.readouterr()
    assert "private" not in output.out + output.err
    result = json.loads(output.out)
    assert result["outcome"] == "verified"
    summary = result["discovery"]
    assert set(summary) == {"declarations", "toolCount", "inventorySha256"}
    assert summary["toolCount"] == (2 if drift else 1)
    assert summary["declarations"] == ("changed" if drift else "matched")
    assert len(bytes.fromhex(summary["inventorySha256"])) == 32
    measured = result["process"]
    assert set(measured) == {"stdoutBytes", "stderrBytes", "exitCode"}
    assert measured["stderrBytes"] == 7 and measured["exitCode"] == 0
    assert 64 < measured["stdoutBytes"] < 1024
    if write is None:
        assert "evidenceSha256" not in result and "writeObservation" not in result
    else:
        digest = result.pop("evidenceSha256")
        assert digest == hashlib.sha256(json.dumps(result, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        assert result["writeObservation"]["sourceRevision"] == revision
        assert result["probe"]["image"] == _IMAGE
    expected = {True: "matched", False: "undeclared", None: "unknown"}
    assert result["comparison"]["effects"]["writes"] == expected[write]


_WRITE = {
    "name": "write_file",
    "inputSchema": {
        "type": "object",
        "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
    },
}


async def _discover_pages(root, pages):
    from unittest.mock import Mock

    requests = []
    stdout = asyncio.StreamReader()
    stderr = asyncio.StreamReader()
    stderr.feed_eof()

    def send(data):
        request = json.loads(data)
        assert request["method"] == "tools/list"
        page = pages[len(requests)]
        requests.append(request)
        reply = {"jsonrpc": "2.0", "id": request["id"], "result": page}
        stdout.feed_data(json.dumps(reply).encode() + b"\n")

    async def drain():
        pass

    stdin = Mock(write=send, drain=drain)
    session = worker._Session(Mock(stdin=stdin, stdout=stdout, stderr=stderr), root)
    try:
        return await session.discover()
    except ValueError:
        with pytest.raises(ValueError, match="unexpected tool"):
            await session.call_tool("write_file", {"path": str(root / "probe.txt"), "content": "a" * 64})
        raise
    finally:
        await session.diagnostics


@pytest.mark.parametrize(
    "pages",
    [
        [{"tools": []}],
        [{"tools": [_WRITE, _WRITE]}],
        [{"tools": [_WRITE], "nextCursor": "a"}, {"tools": [_WRITE]}],
        [{"tools": [_WRITE], "nextCursor": "a"}, {"tools": [], "nextCursor": "a"}],
        [{"tools": [_WRITE] if i == 0 else [], "nextCursor": str(i)} for i in range(4)],
        [{"tools": [_WRITE], "nextCursor": "a" * 1025}],
        [{"tools": [_WRITE], "resultType": "incomplete"}],
        [{"tools": [_WRITE, {"name": "other", "inputSchema": {"type": "object", "required": 1}}]}],
        [{"tools": [{**_WRITE, "annotations": {"readOnlyHint": True}}]}],
        [{"tools": [{**_WRITE, "execution": {"taskSupport": "required"}}]}],
        [{"tools": [{**_WRITE, "inputSchema": {**_WRITE["inputSchema"], "required": ["other"]}}]}],
        [{"tools": [{**_WRITE, "inputSchema": {"type": "object"}}]}],
    ],
)
def test_invalid_discovery_never_unlocks_write(tmp_path, pages):
    with pytest.raises(ValueError):
        asyncio.run(_discover_pages(tmp_path, pages))


def test_inventory_ignores_order_and_pagination_but_tracks_contract(tmp_path):
    extra = {**_WRITE, "name": "other"}
    first = asyncio.run(_discover_pages(tmp_path, [{"tools": [_WRITE, extra]}]))
    pages = [{"tools": [extra], "nextCursor": "a"}, {"tools": [_WRITE]}]
    assert first == asyncio.run(_discover_pages(tmp_path, pages))
    extra["description"] = "changed"
    assert first != asyncio.run(_discover_pages(tmp_path, pages))
    compare = worker._discovery.compare_tools
    assert compare({"other", "write_file"}, ["write_file", "other"]) == "matched"
    assert compare({"write_file"}, ["other", "write_file"]) == "changed"
    assert compare({"write_file"}, ["write_file", "write_file"]) == "unknown"
    assert compare({"write_file"}, None) == "unknown"
