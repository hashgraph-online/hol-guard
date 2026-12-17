"""Exercise the host adapter with a synthetic stdio server, never an external service."""

import asyncio
import json
import os
import shutil
from functools import partial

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
call=json.loads(input())
assert call['method']=='tools/call' and call['params']['name']=='write_file'
args=call['params']['arguments']
path=Path(args['path'])
assert path==Path('/tmp/probe.txt')
path.write_text(args['content'])
reply(call,{"content":[{"type":"text","text":"private answer"}],"isError":False})
sys.stdin.read()
"""


@pytest.mark.parametrize(
    "image,enabled", [("sha256:" + "a" * 64, False), ("python:latest", True), ("sha256:" + "a" * 64, 1)]
)
def test_no_container_without_local_pin_and_explicit_permission(tmp_path, image, enabled, monkeypatch):
    monkeypatch.setattr(worker, "_docker", lambda *args: pytest.fail("unexpected container access"))

    async def run():
        async with worker.isolated_write_session(None, _MANIFEST, tmp_path, image=image, enabled=enabled):
            pytest.fail("unexpected session")

    with pytest.raises(ValueError):
        asyncio.run(run())


@pytest.mark.parametrize("entry", [{"command": "sh"}, {"args": ["-c", "print(1)"]}, {"args": ["../server.py"]}])
def test_rejects_other_commands(entry):
    server = {"command": "python", "args": ["-I", "server.py"], **entry}
    files = ((_MANIFEST, json.dumps({"mcpServers": {"sample": server}})), ("server/server.py", _SERVER))
    with pytest.raises(ValueError):
        worker._entrypoint(binding.ReleaseSource("", files), _MANIFEST)


def test_creation_timeout_cleans_up_by_unique_name(tmp_path, monkeypatch):
    calls = []

    async def docker(*args):
        calls.append(args)
        if args[0] == "create":
            raise asyncio.TimeoutError
        if args[0] == "rm":
            return args[-1].encode()
        return b"null"

    monkeypatch.setattr(worker, "_docker", docker)
    monkeypatch.setattr(worker, "_entrypoint", lambda *args: b"pass")

    async def run():
        async with worker.isolated_write_session(None, _MANIFEST, tmp_path, image="sha256:" + "a" * 64, enabled=True):
            pytest.fail("unexpected session")

    for _ in range(2):
        with pytest.raises(asyncio.TimeoutError):
            asyncio.run(run())
        create, cleanup = calls[-2:]
        name = create[create.index("--name") + 1]
        assert name.startswith("guard-probe-")
        assert cleanup == ("rm", "--force", name)
    assert calls[2] != calls[5]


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
            open_isolated_session=partial(worker.isolated_write_session, image=_IMAGE, enabled=True),
            enabled=True,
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


@pytest.mark.parametrize("fault", ["same", "changed", "revision", "volume", "preflight"])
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
        commands.append(args[0])
        if args[0] == "image":
            return b"{}" if fault == "volume" else b"null"
        if args[0] == "create":
            return b"a" * 64
        if args[0] == "exec":
            raise RuntimeError("private error")
        return b""

    monkeypatch.setattr(worker, "_docker", docker)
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
    assert commands == {"preflight": ["image", "create", "start", "exec", "rm"], "volume": ["image"]}.get(fault, [])
    output = capsys.readouterr()
    assert "private" not in output.out + output.err
    assert json.loads(output.out)["outcome"] == "unavailable"


@pytest.mark.skipif(not _IMAGE, reason="requires an explicitly pinned local image")
@pytest.mark.parametrize("write,code", [(True, 0), (False, 1), (None, 2)])
def test_local_release_command(tmp_path, capsys, write, code):
    root = tmp_path / "scan"
    root.mkdir()
    claims = {"tools": ["write_file"]}
    if write is not None:
        claims["write"] = write
    revision, source = _source(root, claims, script=_SERVER)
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
    assert result["comparison"]["effects"]["writes"] == {0: "matched", 1: "undeclared", 2: "unknown"}[code]
