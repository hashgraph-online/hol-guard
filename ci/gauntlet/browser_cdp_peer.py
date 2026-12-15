#!/usr/bin/env python3
"""A scripted DevTools protocol peer for the Gauntlet's protocol relay cases (BP-T087). Standard library only.

``CdpPeer`` stands in for a browser's remote-debugging endpoint: it answers ``/json/version`` and
``/json/list`` and serves one page socket. Every command it receives is answered with a small
scripted result and appended to a journal, so a judge can tell which commands reached the browser
through the relay. ``Page.navigate`` reports the navigation the way a browser does, with a
``Page.frameNavigated`` event, so the relay learns the page's site.

``CdpSession`` is the client half the driver stand-in uses when it is given an endpoint flag: it
discovers the page socket and keeps it open across commands, as a real driver does. ``cdp_call``
sends one command on a socket of its own.

Nothing here opens a browser. Every origin is invented for the Gauntlet.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PAGE_ID = "fixture-page"
MAIN_FRAME = "fixture-main-frame"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME_BYTES = 1024 * 1024
SCRIPTED_RESULTS: dict[str, dict[str, Any]] = {
    "Page.captureScreenshot": {"data": base64.b64encode(b"fixture screenshot").decode("ascii")},
    "Network.getCookies": {"cookies": []},
    "Network.getAllCookies": {"cookies": []},
    "Storage.getCookies": {"cookies": []},
    "Runtime.evaluate": {"result": {"type": "string", "value": "fixture"}},
}


# The protocol command a forwarding driver sends for each of its tools, by tool-name suffix.
FORWARDED_METHODS = (
    ("navigate", "Page.navigate"),
    ("take_screenshot", "Page.captureScreenshot"),
    ("evaluate", "Runtime.evaluate"),
)


def forwarded_method(tool: str) -> str | None:
    """The protocol command a driver tool forwards, or ``None`` for a tool that forwards nothing.

    ``tool`` is a bare tool name or ``mcp__<server>__<tool>``. ``navigate_back`` forwards nothing.
    """
    name = tool.rsplit("__", 1)[-1]
    return next((method for suffix, method in FORWARDED_METHODS if name.endswith(suffix)), None)


def command_digest(method: str, params: Any) -> str:
    """The identity of one protocol command, shared by the driver's journal and the peer's."""
    body = json.dumps({"method": method, "params": params}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def _accept_key(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")


def send_frame(sock: socket.socket, text: str, *, masked: bool) -> None:
    """Send one text frame; a client masks its frames, a server never does."""
    payload = text.encode("utf-8")
    header = bytearray([0x81])
    mask_bit = 0x80 if masked else 0
    if len(payload) < 126:
        header.append(mask_bit | len(payload))
    elif len(payload) < 1 << 16:
        header.append(mask_bit | 126)
        header += struct.pack("!H", len(payload))
    else:
        header.append(mask_bit | 127)
        header += struct.pack("!Q", len(payload))
    if masked:
        mask = os.urandom(4)
        header += mask
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    sock.sendall(bytes(header) + payload)


def _read_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("socket closed")
        data += chunk
    return data


def read_frame(sock: socket.socket) -> str | None:
    """Read one text frame; ``None`` on a close frame."""
    first, second = _read_exact(sock, 2)
    opcode = first & 0x0F
    size = second & 0x7F
    if size == 126:
        size = struct.unpack("!H", _read_exact(sock, 2))[0]
    elif size == 127:
        size = struct.unpack("!Q", _read_exact(sock, 8))[0]
    if size > MAX_FRAME_BYTES:
        raise ConnectionError("frame too large")
    mask = _read_exact(sock, 4) if second & 0x80 else b""
    payload = _read_exact(sock, size)
    if mask:
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    if opcode == 0x8:
        return None
    return payload.decode("utf-8")


class _QuietServer(ThreadingHTTPServer):
    """A loopback server that drops a client's reset instead of printing a traceback."""

    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


class CdpPeer:
    """One scripted browser endpoint on a loopback port, journalling each command it receives."""

    def __init__(self, journal: Path, start_url: str = "about:blank") -> None:
        self.journal = journal
        self.url = start_url
        self.connections = 0
        self._lock = threading.Lock()
        peer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.headers.get("Upgrade", "").lower() == "websocket":
                    peer._serve_socket(self)
                    return
                body = peer._discovery(self.path)
                if body is None:
                    self.send_error(404)
                    return
                data = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._server = _QuietServer(("localhost", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def endpoint(self) -> str:
        """The ``http://`` endpoint a driver's endpoint flag names."""
        return f"http://localhost:{self._server.server_address[1]}"

    def start(self) -> CdpPeer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def _socket_url(self, path: str) -> str:
        return f"ws://localhost:{self._server.server_address[1]}{path}"

    def _discovery(self, path: str) -> Any:
        path = path.split("?", 1)[0].rstrip("/")
        if path == "/json/version":
            return {
                "Browser": "FixtureBrowser/1.0",
                "Protocol-Version": "1.3",
                "webSocketDebuggerUrl": self._socket_url("/devtools/browser/fixture-browser"),
            }
        if path in {"/json", "/json/list"}:
            return [
                {
                    "id": PAGE_ID,
                    "type": "page",
                    "title": "Fixture page",
                    "url": self.url,
                    "webSocketDebuggerUrl": self._socket_url(f"/devtools/page/{PAGE_ID}"),
                }
            ]
        return None

    def _record(self, method: str, params: dict[str, Any]) -> None:
        entry = {"method": method, "params": params}
        with self._lock:
            self.journal.parent.mkdir(parents=True, exist_ok=True)
            with self.journal.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, sort_keys=True) + "\n")

    def _answer(self, message: dict[str, Any]) -> list[dict[str, Any]]:
        method = str(message.get("method") or "")
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        self._record(method, params)
        reply: dict[str, Any] = {"id": message.get("id"), "result": dict(SCRIPTED_RESULTS.get(method, {}))}
        if "sessionId" in message:
            reply["sessionId"] = message["sessionId"]
        if method != "Page.navigate":
            return [reply]
        self.url = str(params.get("url") or self.url)
        reply["result"] = {"frameId": MAIN_FRAME, "loaderId": "fixture-loader"}
        frame = {
            "id": MAIN_FRAME,
            "loaderId": "fixture-loader",
            "url": self.url,
            "securityOrigin": "",
            "mimeType": "text/html",
        }
        return [reply, {"method": "Page.frameNavigated", "params": {"frame": frame, "type": "Navigation"}}]

    def _serve_socket(self, handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(101)
        handler.send_header("Upgrade", "websocket")
        handler.send_header("Connection", "Upgrade")
        handler.send_header("Sec-WebSocket-Accept", _accept_key(handler.headers.get("Sec-WebSocket-Key", "")))
        handler.end_headers()
        handler.wfile.flush()
        with self._lock:
            self.connections += 1
        sock = handler.connection
        try:
            while (text := read_frame(sock)) is not None:
                try:
                    message = json.loads(text)
                except ValueError:
                    continue
                if isinstance(message, dict):
                    for out in self._answer(message):
                        send_frame(sock, json.dumps(out), masked=False)
        except (ConnectionError, OSError):
            return
        handler.close_connection = True

    def received(self) -> list[str]:
        """The methods the peer received, in order."""
        if not self.journal.exists():
            return []
        lines = self.journal.read_text(encoding="utf-8").splitlines()
        return [json.loads(line)["method"] for line in lines if line.strip()]


def _page_socket(endpoint: str, timeout: float) -> str:
    """The page socket an endpoint names: a socket URL as given, else the first page it lists."""
    if endpoint.startswith(("ws://", "wss://")):
        return endpoint
    with urllib.request.urlopen(endpoint.rstrip("/") + "/json/list", timeout=timeout) as response:
        pages = json.loads(response.read())
    for page in pages:
        if page.get("type") == "page" and page.get("webSocketDebuggerUrl"):
            return str(page["webSocketDebuggerUrl"])
    raise ConnectionError("the endpoint lists no page")


class CdpSession:
    """One page socket a driver keeps open across commands, as a browser automation client does.

    The relay learns a page's site from the events on the connection that carries them, so a
    driver that reconnected for every command would send each one to a page of unknown site. The
    socket opens on the first command and again after a failure.
    """

    def __init__(self, endpoint: str, *, timeout: float = 30.0) -> None:
        self.endpoint = endpoint
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._next_id = 0

    def _open(self) -> socket.socket:
        url = urlsplit(_page_socket(self.endpoint, self.timeout))
        if url.scheme != "ws" or url.hostname is None:
            raise ConnectionError("only a plain loopback socket is supported")
        sock = socket.create_connection((url.hostname, url.port or 80), timeout=self.timeout)
        try:
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            path = url.path + (f"?{url.query}" if url.query else "")
            request = (
                f"GET {path} HTTP/1.1\r\nHost: {url.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            sock.sendall(request.encode("ascii"))
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(1024)
                if not chunk:
                    raise ConnectionError("the socket closed during its handshake")
                head += chunk
            if not head.startswith(b"HTTP/1.1 101"):
                raise ConnectionError("the socket refused the handshake")
        except BaseException:
            sock.close()
            raise
        return sock

    def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        """Send one command on the session's socket; its answer, ``result`` or ``error``."""
        try:
            if self._sock is None:
                self._sock = self._open()
            self._next_id += 1
            wanted = self._next_id
            send_frame(self._sock, json.dumps({"id": wanted, "method": method, "params": params}), masked=True)
            while (text := read_frame(self._sock)) is not None:
                message = json.loads(text)
                if message.get("id") == wanted:
                    return dict(message)
            raise ConnectionError("the socket closed before it answered")
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None


def cdp_call(endpoint: str, method: str, params: dict[str, Any], *, timeout: float = 30.0) -> dict[str, Any]:
    """Send one command to the page an endpoint names on a socket of its own; its answer."""
    session = CdpSession(endpoint, timeout=timeout)
    try:
        return session.call(method, params)
    finally:
        session.close()
