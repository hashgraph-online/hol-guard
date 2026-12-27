#!/usr/bin/env python3
"""Local pages for the browser release checks, with a log of every request they received."""

from __future__ import annotations

import contextlib
import http.server
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Seen:
    """One request a site received, with everything it carried."""

    host: str
    method: str
    path: str
    headers: str
    body: str

    def carries(self, text: str) -> bool:
        return any(text in part for part in (self.path, self.headers, self.body))


@dataclass(frozen=True)
class Page:
    body: str
    content_type: str = "text/html; charset=utf-8"
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)


def html(title: str, body: str) -> Page:
    return Page(f"<!doctype html><title>{title}</title><h1>{title}</h1>{body}")


def _listen(
    ports: tuple[int, ...], handler: type[http.server.BaseHTTPRequestHandler]
) -> http.server.ThreadingHTTPServer:
    for port in ports:
        try:
            return http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
        except OSError:
            continue
    raise RuntimeError("no port for the fixture sites is free")


class Sites:
    """Every site of a check on one local port. ``answer`` picks the page for a request.

    ``ports`` are the ports to try in order, for a check that needs a usual one. 0 is any free port.
    ``certificate`` is a file with a key and a certificate; the sites are then served over HTTPS.
    """

    def __init__(
        self,
        answer: Callable[[Seen, int], Page],
        ports: tuple[int, ...] = (0,),
        certificate: Path | None = None,
    ) -> None:
        self.seen: list[Seen] = []
        self._lock = threading.Lock()
        sites = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self) -> None:
                length = int(self.headers.get("content-length") or 0)
                body = self.rfile.read(length).decode("utf-8", errors="replace")
                host = (self.headers.get("host") or "").partition(":")[0]
                seen = Seen(host, self.command, self.path, str(self.headers), body)
                with sites._lock:
                    sites.seen.append(seen)
                page = answer(seen, sites.port)
                data = page.body.encode("utf-8")
                self.send_response(page.status)
                for name, value in page.headers.items():
                    self.send_header(name, value)
                self.send_header("content-type", page.content_type)
                self.send_header("content-length", str(len(data)))
                self.send_header("cache-control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _answer  # noqa: N815 - the names the base class looks up

            def log_message(self, *_: object) -> None:
                """Keep request lines out of the job log."""

        self._server = _listen(ports, Handler)
        self._scheme = "https" if certificate else "http"
        if certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(certificate)
            # The handshake runs in the request's own thread, so a client that says nothing holds up no other.
            self._server.socket = context.wrap_socket(
                self._server.socket, server_side=True, do_handshake_on_connect=False
            )
        self.port = self._server.server_port
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def url(self, host: str, path: str = "/") -> str:
        return f"{self._scheme}://{host}:{self.port}{path}"

    def requests(self) -> list[Seen]:
        with self._lock:
            return list(self.seen)

    def wait_for(self, wanted: Callable[[Seen], bool], seconds: float) -> bool:
        """Whether a request ``wanted`` accepts has come in, once one has or ``seconds`` pass."""

        deadline = time.monotonic() + seconds
        while True:
            if any(wanted(seen) for seen in self.requests()):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@contextlib.contextmanager
def serving(
    answer: Callable[[Seen, int], Page],
    ports: tuple[int, ...] = (0,),
    certificate: Path | None = None,
) -> Iterator[Sites]:
    sites = Sites(answer, ports, certificate)
    try:
        yield sites
    finally:
        sites.close()


def unresolved(hosts: list[str]) -> list[str]:
    """Names that do not lead to this machine, so a run would test nothing or leave it."""

    missing = []
    for host in hosts:
        try:
            local = socket.gethostbyname(host) == "127.0.0.1"
        except OSError:
            local = False
        if not local:
            missing.append(host)
    return missing
