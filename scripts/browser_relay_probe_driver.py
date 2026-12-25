#!/usr/bin/env python3
"""The stand-in browser driver that ``bench_browser_relay.py`` runs behind the protocol relay.

The bench registers it as ``npx -y <exact pinned driver> --isolated``, so Guard treats it as that
driver: it starts Chrome, puts the protocol relay in front and passes the relay's address. This
program connects there, starts a second Chrome of its own with the same arguments, and sends the
same protocol commands to both in turn. The difference is what the relay adds.

It only sends commands a driver uses to follow a page, which need no tool call. Standard library
only.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

SETTINGS = "probe.json"
RESULT = "result.json"
_ANSWER_SECONDS = 30.0
_CHROME_START_SECONDS = 30.0
# Where Chrome's own installers put it: the same places Guard looks.
_CHROME = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/opt/google/chrome/chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/google-chrome",
)
# (name, method, parameters, whether it goes to the page)
COMMANDS: tuple[tuple[str, str, dict[str, Any], bool], ...] = (
    ("browser_version", "Browser.getVersion", {}, False),
    ("list_targets", "Target.getTargets", {}, False),
    ("frame_tree", "Page.getFrameTree", {}, True),
    ("runtime_enable", "Runtime.enable", {}, True),
)


def encode_text(payload: bytes, mask: bytes) -> bytes:
    """One masked client text frame."""

    size = len(payload)
    if size < 126:
        head = struct.pack(">BB", 0x81, 0x80 | size)
    elif size < 65536:
        head = struct.pack(">BBH", 0x81, 0x80 | 126, size)
    else:
        head = struct.pack(">BBQ", 0x81, 0x80 | 127, size)
    key = (mask * (size // 4 + 1))[:size]
    body = (int.from_bytes(payload, "big") ^ int.from_bytes(key, "big")).to_bytes(size, "big")
    return head + mask + body


class Connection:
    """A DevTools connection that sends one command at a time."""

    def __init__(self, url: str) -> None:
        parts = urllib.parse.urlsplit(url)
        assert parts.hostname is not None and parts.port is not None
        self._socket = socket.create_connection((parts.hostname, parts.port), timeout=_ANSWER_SECONDS)
        self._socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        self._socket.sendall(
            (
                f"GET {parts.path} HTTP/1.1\r\nHost: {parts.hostname}:{parts.port}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
        )
        self._reader = self._socket.makefile("rb")
        status = self._reader.readline()
        if b" 101 " not in status:
            raise RuntimeError(f"the connection was refused: {status.decode('latin-1').strip()}")
        while self._reader.readline() not in (b"\r\n", b""):
            pass
        self._next_id = 0

    def _exactly(self, size: int) -> bytes:
        data = self._reader.read(size)
        if len(data) != size:
            raise RuntimeError("the connection closed")
        return data

    def _message(self) -> bytes:
        """The next whole message; control frames are skipped."""

        parts: list[bytes] = []
        while True:
            first, second = self._exactly(2)
            size = second & 0x7F
            if size == 126:
                (size,) = struct.unpack(">H", self._exactly(2))
            elif size == 127:
                (size,) = struct.unpack(">Q", self._exactly(8))
            payload = self._exactly(size)
            opcode = first & 0x0F
            if opcode == 8:
                raise RuntimeError("the browser side closed the connection")
            if opcode > 2:
                continue
            parts.append(payload)
            if first & 0x80:
                return b"".join(parts)

    def command(self, method: str, params: dict[str, Any], session: str | None = None) -> tuple[float, dict[str, Any]]:
        """Send one command; the round trip in milliseconds and its result."""

        self._next_id += 1
        message: dict[str, Any] = {"id": self._next_id, "method": method, "params": params}
        if session is not None:
            message["sessionId"] = session
        frame = encode_text(json.dumps(message).encode("utf-8"), os.urandom(4))
        started = time.perf_counter_ns()
        self._socket.sendall(frame)
        while True:
            answer = self._message()
            elapsed = (time.perf_counter_ns() - started) / 1e6
            decoded = json.loads(answer)
            if decoded.get("id") != self._next_id:
                continue
            if "error" in decoded:
                raise RuntimeError(f"{method} was refused: {decoded['error'].get('message')}")
            return elapsed, decoded["result"]

    def open_page(self) -> str:
        """Attach to the page the browser opened with; its session id."""

        deadline = time.monotonic() + _ANSWER_SECONDS
        while time.monotonic() < deadline:
            _, found = self.command("Target.getTargets", {})
            pages = [target["targetId"] for target in found["targetInfos"] if target["type"] == "page"]
            if pages:
                _, attached = self.command("Target.attachToTarget", {"targetId": pages[0], "flatten": True})
                return str(attached["sessionId"])
            time.sleep(0.05)
        raise RuntimeError("the browser opened no page")

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self._socket.shutdown(socket.SHUT_RDWR)
        self._socket.close()


def endpoint_from(arguments: list[str]) -> str:
    """The relay address Guard added to the driver's arguments."""

    for flag in ("--cdp-endpoint", "--wsEndpoint"):
        if flag in arguments[:-1]:
            return arguments[arguments.index(flag) + 1]
        for argument in arguments:
            if argument.startswith(f"{flag}="):
                return argument.partition("=")[2]
    raise RuntimeError("Guard passed no relay address: the browser is not behind the protocol relay")


def socket_url(endpoint: str) -> str:
    if endpoint.startswith("ws://"):
        return endpoint
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"{endpoint.rstrip('/')}/json/version", timeout=_CHROME_START_SECONDS) as answer:
        return str(json.load(answer)["webSocketDebuggerUrl"])


def chrome_arguments(profile: str) -> list[str]:
    """Guard's own arguments for a browser it starts, with a debugging port in place of its pipe."""

    arguments = [
        "--remote-debugging-port=0",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        "--use-mock-keychain",
    ]
    shows_windows = sys.platform == "darwin" or os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    if not shows_windows:
        arguments.append("--headless=new")
    return [*arguments, "about:blank"]


@contextlib.contextmanager
def own_chrome() -> Iterator[str]:
    """A headless or windowed Chrome like the one Guard starts; its browser socket URL."""

    chrome = next((path for path in _CHROME if Path(path).is_file()), None)
    if chrome is None:
        raise RuntimeError("Google Chrome is not installed")
    with tempfile.TemporaryDirectory(prefix="relay-direct-", ignore_cleanup_errors=True) as profile:
        process = subprocess.Popen(
            [chrome, *chrome_arguments(profile)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            port_file = Path(profile) / "DevToolsActivePort"
            deadline = time.monotonic() + _CHROME_START_SECONDS
            lines: list[str] = []
            while len(lines) < 2:
                if time.monotonic() > deadline or process.poll() is not None:
                    raise RuntimeError("the comparison browser did not start")
                time.sleep(0.05)
                with contextlib.suppress(OSError):
                    lines = port_file.read_text(encoding="utf-8").splitlines()
            yield f"ws://127.0.0.1:{int(lines[0])}{lines[1].strip()}"
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def measure(endpoint: str, warmup: int, samples: int) -> dict[str, dict[str, list[float]]]:
    """Round trips per command through the relay and straight to a browser, in matched pairs."""

    connections: dict[str, Connection] = {}
    with own_chrome() as direct_url:
        try:
            connections["relay"] = Connection(socket_url(endpoint))
            connections["direct"] = Connection(direct_url)
            sessions = {route: connection.open_page() for route, connection in connections.items()}
            times: dict[str, dict[str, list[float]]] = {name: {"relay": [], "direct": []} for name, *_ in COMMANDS}
            for index in range(warmup + samples):
                order = ("relay", "direct") if index % 2 == 0 else ("direct", "relay")
                for name, method, params, on_page in COMMANDS:
                    for route in order:
                        session = sessions[route] if on_page else None
                        elapsed, _ = connections[route].command(method, params, session)
                        if index >= warmup:
                            times[name][route].append(elapsed)
            return times
        finally:
            for connection in connections.values():
                connection.close()


def run_probe(folder: Path, arguments: list[str]) -> None:
    """Measure once and leave the outcome beside the settings, whole or not at all."""

    try:
        settings = json.loads((folder / SETTINGS).read_text(encoding="utf-8"))
        outcome: dict[str, object] = {"times_ms": measure(endpoint_from(arguments), **settings)}
    except Exception as error:  # the bench reports why a probe broke
        outcome = {"error": f"{type(error).__name__}: {error}"[:500]}
    partial = folder / f"{RESULT}.partial"
    partial.write_text(json.dumps(outcome), encoding="utf-8")
    partial.replace(folder / RESULT)


def serve(folder: Path, arguments: list[str]) -> None:
    """Enough of an MCP server for a Guard session; measuring starts once the client is ready."""

    for line in sys.stdin:
        with contextlib.suppress(ValueError):
            message = json.loads(line)
            method, request = message.get("method"), message.get("id")
            if method == "notifications/initialized":
                threading.Thread(target=run_probe, args=(folder, arguments), daemon=True).start()
            if request is None or method is None:
                continue
            result: dict[str, object] = {}
            if method == "initialize":
                result = {
                    "protocolVersion": message["params"]["protocolVersion"],
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "relay-probe", "version": "1"},
                }
            elif method == "tools/list":
                result = {"tools": []}
            print(json.dumps({"jsonrpc": "2.0", "id": request, "result": result}), flush=True)


if __name__ == "__main__":
    serve(Path(sys.argv[1]), sys.argv[2:])
