"""The scripted DevTools peer and the driver stand-in's forwarding, without Guard in between."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from ci.gauntlet.browser_cdp_peer import CdpPeer, cdp_call
from ci.gauntlet.browser_fixtures import REFERENCE_DRIVER, install_server

DOCS = "https://docs.example.test/guide/getting-started"


@pytest.fixture
def peer(tmp_path: Path) -> Iterator[CdpPeer]:
    running = CdpPeer(tmp_path / "peer.jsonl").start()
    try:
        yield running
    finally:
        running.stop()


def test_the_peer_lists_one_page_and_journals_each_command(peer: CdpPeer) -> None:
    navigated = cdp_call(peer.endpoint, "Page.navigate", {"url": DOCS})
    cookies = cdp_call(peer.endpoint, "Network.getCookies", {})
    assert navigated["result"]["frameId"]
    assert cookies["result"] == {"cookies": []}
    assert peer.received() == ["Page.navigate", "Network.getCookies"]
    assert peer.url == DOCS


def _call(launch: list[str], tool: str, arguments: dict[str, object]) -> dict[str, object]:
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}
    done = subprocess.run(launch, input=json.dumps(request) + "\n", capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return dict(json.loads(done.stdout)["result"])


def _launch(home: Path, *flags: str) -> list[str]:
    server, reference, _ = install_server(home)
    journal = home / "calls.jsonl"
    return [sys.executable, "-u", str(server), str(reference), str(journal), REFERENCE_DRIVER, *flags]


def test_with_an_endpoint_flag_the_stand_in_forwards_browser_commands(tmp_path: Path, peer: CdpPeer) -> None:
    launch = _launch(tmp_path, "--isolated", f"--cdp-endpoint={peer.endpoint}")
    navigated = _call(launch, "browser_navigate", {"url": DOCS})
    shot = _call(launch, "browser_take_screenshot", {})
    assert navigated["isError"] is False
    assert shot["isError"] is False
    assert peer.received() == ["Page.navigate", "Page.captureScreenshot"]


def test_without_an_endpoint_flag_nothing_is_forwarded(tmp_path: Path, peer: CdpPeer) -> None:
    result = _call(_launch(tmp_path, "--isolated"), "browser_navigate", {"url": DOCS})
    assert result["isError"] is False
    assert peer.received() == []


def test_a_refused_command_is_a_tool_error(tmp_path: Path) -> None:
    # Nothing listens on the endpoint, as when the relay holds the connection.
    launch = _launch(tmp_path, "--cdp-endpoint=http://localhost:9")
    result = _call(launch, "browser_navigate", {"url": DOCS})
    assert result["isError"] is True
