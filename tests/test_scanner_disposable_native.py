"""Passive operator-discovery proofs using the actual selected Rust runtime."""

import asyncio
import json
import time
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.native_mcp_discovery_transport import select
from scripts import scanner_disposable as worker


def test_total_protocol_output_is_bounded(tmp_path, native_hook_force):
    async def run():
        process = SimpleNamespace(stdout=asyncio.StreamReader(), stderr=asyncio.StreamReader())
        process.stderr.feed_eof()
        transport = select(deadline=time.monotonic() + 5)
        assert transport is not None
        session = worker._Session(process, tmp_path, transport)
        for i in range(2):
            payload = {"jsonrpc": "2.0", "id": str(i), "result": {"text": "a" * 33000}}
            process.stdout.feed_data(json.dumps(payload).encode() + b"\n")
        assert len((await session._receive("0"))["text"]) == 33000
        with pytest.raises(RuntimeError, match="protocol output limit"):
            await session._receive("1")
        assert await session.diagnostics == 0

    asyncio.run(run())


@pytest.mark.parametrize(
    "line",
    [
        b'{"jsonrpc":"2.0","id":"b","result":{}}\n',
        b'{"jsonrpc":"2.0","id":"a","result":{},"error":{}}\n',
        b'{"jsonrpc":"2.0","id":"a","result":{},"result":{}}\n',
        b'{"jsonrpc":"2.0","id":"a","result":{}}',
    ],
)
def test_rejects_unrelated_or_ambiguous_response(line, native_hook_force):
    with pytest.raises(ValueError):
        transport = select(deadline=time.monotonic() + 5)
        assert transport is not None
        worker._discovery.reply(transport, time.monotonic() + 5, worker._discovery.capture(line, "a"))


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
    transport = select(deadline=time.monotonic() + 5)
    assert transport is not None
    session = worker._Session(Mock(stdin=stdin, stdout=stdout, stderr=stderr), root, transport)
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
        [
            {
                "tools": [
                    _WRITE,
                    {"name": "other", "inputSchema": {"type": "object", "required": 1}},
                ]
            }
        ],
        [{"tools": [{**_WRITE, "annotations": {"readOnlyHint": True}}]}],
        [{"tools": [{**_WRITE, "execution": {"taskSupport": "required"}}]}],
        [
            {
                "tools": [
                    {
                        **_WRITE,
                        "inputSchema": {**_WRITE["inputSchema"], "required": ["other"]},
                    }
                ]
            }
        ],
        [{"tools": [{**_WRITE, "inputSchema": {"type": "object"}}]}],
    ],
)
def test_invalid_discovery_never_unlocks_write(tmp_path, pages, native_hook_force):
    with pytest.raises(ValueError):
        asyncio.run(_discover_pages(tmp_path, pages))


def test_inventory_ignores_order_and_pagination_but_tracks_contract(tmp_path, native_hook_force):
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


def test_missing_native_preflight_refuses_without_another_parser(monkeypatch):
    monkeypatch.setattr(worker._discovery, "valid_tool_schemas", lambda tools: True)
    monkeypatch.setattr(worker._discovery, "select", lambda **kwargs: None)
    with pytest.raises(RuntimeError, match="native discovery unavailable"):
        worker._discovery.check_validator()
