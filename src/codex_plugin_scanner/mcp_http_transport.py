"""One authorized discovery exchange over pinned HTTPS, without cookies or redirects."""

from __future__ import annotations

import http.client
import json
import re
import socket
import threading
import time
from contextlib import suppress
from urllib.parse import ParseResult

from .mcp_stdio_capabilities import MCP_PROTOCOL_VERSIONS
from .pinned_https import _PinnedHTTPSConnection, _remaining_seconds


class DiscoveryStatusError(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


def _read_event(response: http.client.HTTPResponse, limit: int) -> bytes:
    """Read one response event. Comments and empty priming events carry no result."""
    data: list[bytes] = []
    for _ in range(512):
        line = response.readline(limit + 1)
        limit -= len(line)
        if not line or limit < 0 or not line.endswith(b"\n"):
            break
        line = line.removesuffix(b"\n").removesuffix(b"\r")
        line.decode("utf-8")
        if b"\r" in line:
            break
        if not line:
            if data:
                payload = b"\n".join(data)
                if payload:
                    return payload
                data.clear()
            continue
        if line.startswith(b":") or line.startswith((b"id:", b"retry:")):
            continue
        if line in (b"event: message", b"event:message"):
            continue
        if not line.startswith(b"data:"):
            break
        data.append(line[5:].removeprefix(b" "))
    raise ValueError("No bounded response event")


def _interrupt(sock: socket.socket) -> None:
    with suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


class DiscoveryTransport:
    def __init__(self, parsed: ParseResult, address: str, version: str, deadline: float) -> None:
        self.parsed = parsed
        self.address = address
        self.version = version
        self.deadline = deadline
        self.session: str | None = None

    def post(self, frame: bytes, limit: int) -> bytes:
        request = json.loads(frame)
        method = request["method"]
        modern = self.version == MCP_PROTOCOL_VERSIONS[0]
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if method != "initialize":
            headers["MCP-Protocol-Version"] = self.version
        if modern:
            headers["Mcp-Method"] = method
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        host = self.parsed.hostname
        if not host or limit <= 0:
            raise ValueError("Missing endpoint or exhausted budget")
        connection = _PinnedHTTPSConnection(host, self.parsed.port or 443, self.address, deadline=self.deadline)
        try:
            connection.connect()
            sock = connection.sock
            if sock is None:
                raise OSError
            timer = threading.Timer(_remaining_seconds(self.deadline), _interrupt, args=(sock,))
            timer.daemon = True
            timer.start()
            try:
                connection.request("POST", self.parsed.path or "/", body=frame, headers=headers)
                with connection.getresponse() as response:
                    return self._receive(response, method, limit)
            finally:
                timer.cancel()
        finally:
            connection.close()

    def _receive(self, response: http.client.HTTPResponse, method: str, limit: int) -> bytes:
        notification = method.startswith("notifications/")
        if response.status != (202 if notification else 200):
            raise DiscoveryStatusError(response.status)
        sessions = response.headers.get_all("Mcp-Session-Id", [])
        if sessions:
            if len(sessions) != 1 or not re.fullmatch(r"[!-~]{1,512}", sessions[0]):
                raise ValueError("Invalid session")
            if method == "initialize":
                self.session = sessions[0]
            elif sessions[0] != self.session:
                raise ValueError("Unexpected session")
        if notification:
            if response.read(1):
                raise ValueError("Nonempty acknowledgement")
            return b""
        if len(response.headers.get_all("Content-Type", [])) != 1:
            raise ValueError("Missing or ambiguous media type")
        media = response.headers.get_content_type()
        if media == "text/event-stream":
            return _read_event(response, limit)
        if media != "application/json":
            raise ValueError("Unexpected media type")
        size = response.length
        body = response.read(limit + 1)
        if len(body) > limit or (size is not None and len(body) != size):
            raise ValueError("Incomplete or oversized response")
        return body

    def exchange(self, frame: bytes, limit: int) -> bytes:
        _remaining_seconds(self.deadline)
        try:
            result = self.post(frame, limit)
            _remaining_seconds(self.deadline)
            return result
        except (OSError, http.client.HTTPException, ValueError, KeyboardInterrupt) as error:
            # Modern cancellation is the stream close. Legacy cancellation is
            # explicit and only applies to an outstanding list request.
            request = json.loads(frame)
            expired = time.monotonic() >= self.deadline or isinstance(error, TimeoutError)
            if (
                (expired or isinstance(error, KeyboardInterrupt))
                and self.version == MCP_PROTOCOL_VERSIONS[1]
                and request["method"].endswith("/list")
            ):
                self.deadline = time.monotonic() + 1
                cancel = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": request["id"]}}
                with suppress(Exception):
                    self.post(json.dumps(cancel).encode(), 1024)
            if expired and not isinstance(error, KeyboardInterrupt):
                raise TimeoutError from error
            raise
