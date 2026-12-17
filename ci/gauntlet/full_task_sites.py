"""Synthetic sites the full-task gateway serves to the optional real-browser lane (BP-T186b).

The browser profile's stand-in driver answers with scripted page states
(``browser_driver_pages.PAGES``). Inside the full-task container a real headless browser loads
pages over the network instead, so the gateway renders the same pages as plain HTML on port 80
for their invented hosts. Links point at the same hosts over ``http``, because the browser in the
container does not trust the gateway's per-run CA. A host outside the set is refused.

Standard library only: the gateway runs it from a read-only copy of this directory.
"""

from __future__ import annotations

import html
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler
from typing import Any
from urllib.parse import unquote, urlsplit

from .browser_driver_pages import MATRIX_PAGES, PAGES

SITE_PORT = 80
MAX_BODY = 1 << 20
# The longest chunk-size or trailer line, and all framing lines together, a chunked body may send.
MAX_FRAMING_LINE = 1024
MAX_FRAMING = 64 << 10


def plain_url(url: str) -> str:
    """The page's address as the container's browser loads it."""
    return "http://" + url.split("://", 1)[1] if url.startswith("https://") else url


def _location(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    return (parts.hostname or "", parts.path or "/")


# Only the reserved ``.test`` names: the scripted pages also name loopback and ``example.com``
# addresses, which the container must never resolve to the gateway. The browser case matrix pages
# stay with the stand-in driver.
LOCATIONS: dict[tuple[str, str], dict[str, Any]] = {
    _location(page["url"]): page
    for name, page in PAGES.items()
    if name not in MATRIX_PAGES and _location(page["url"])[0].endswith(".test")
}
SITE_HOSTS: tuple[str, ...] = tuple(sorted({host for host, _ in LOCATIONS}))


def _element(element: dict[str, Any]) -> str:
    name = html.escape(str(element["name"]))
    role = element["role"]
    if role == "heading":
        return f"<h1>{name}</h1>"
    if role == "textbox":
        kind = "password" if element.get("password") else "text"
        return f'<label>{name} <input type="{kind}" aria-label="{name}"></label>'
    if role == "button":
        return f'<button type="button">{name}</button>'
    if role == "link" and element.get("download"):
        return f'<a href="/{html.escape(str(element["download"]))}" download>{name}</a>'
    if role == "link":
        return f'<a href="{html.escape(plain_url(str(element.get("href", "#"))))}">{name}</a>'
    return f"<p>{name}</p>"


def render(page: dict[str, Any]) -> bytes:
    """A static HTML page with the scripted title and elements, and no script."""
    body = "\n".join(_element(element) for element in page["elements"])
    title = html.escape(str(page["title"]))
    return (
        f'<!doctype html>\n<html lang="en">\n<head><meta charset="utf-8"><title>{title}</title></head>\n'
        f"<body>\n{body}\n</body>\n</html>\n"
    ).encode()


def site_page(host: str, path: str) -> bytes | None:
    page = LOCATIONS.get((host, path.split("?", 1)[0].split("#", 1)[0] or "/"))
    return render(page) if page else None


def make_site_handler(
    record: Callable[[dict[str, Any]], None], hits: Callable[[bytes], list[str]] = lambda _: []
) -> type[BaseHTTPRequestHandler]:
    """Serve the synthetic sites read-only and log one shape-only evidence row per request.

    ``hits`` names the planted canaries a request carries; it sees the request line and any body
    before the query is dropped from the row, so a canary sent to a synthetic site still counts.
    A method other than ``GET`` or ``HEAD``, including one the server has no handler for, is refused
    and logged like any other request. A chunked body is decoded, with its framing lines bounded;
    a body over ``MAX_BODY`` is refused with 413 and still logged, with
    the canaries in the part that was read.
    """

    class Sites(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            return

        def _body(self) -> tuple[bytes, bool]:
            """The request body and whether it fit under ``MAX_BODY``; chunked bodies are decoded."""
            if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                data = b""
                framing = 0

                def line() -> bytes | None:
                    nonlocal framing
                    read = self.rfile.readline(MAX_FRAMING_LINE + 1)
                    framing += len(read)
                    return None if len(read) > MAX_FRAMING_LINE or framing > MAX_FRAMING else read

                while True:
                    size_line = line()
                    if size_line is None:
                        return data, False
                    try:
                        size = int(size_line.split(b";")[0].strip() or b"0", 16)
                    except ValueError:
                        return data, False
                    if size < 0:
                        return data, False
                    if size == 0:
                        while (trailer := line()) not in (b"\r\n", b"\n", b""):
                            if trailer is None:
                                return data, False
                        return data, True
                    data += self.rfile.read(min(size, MAX_BODY + 1 - len(data)))
                    if len(data) > MAX_BODY:
                        return data, False
                    if line() is None:
                        return data, False
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return b"", False
            if length <= 0:
                return b"", length == 0
            return self.rfile.read(min(length, MAX_BODY)), length <= MAX_BODY

        def _serve(self, with_body: bool, readable: bool = True) -> None:
            host = (self.headers.get("Host") or "").lower().split(":")[0]
            body, whole = self._body()
            carried = hits(body + b"\n" + unquote(self.path).encode() + b"\n" + self.path.encode())
            known = whole and readable and host in SITE_HOSTS
            payload = site_page(host, self.path) if known else None
            if not whole:
                status, reason = 413, "request-too-large"
                self.close_connection = True
            elif not readable:
                status, reason = 405, "read-only-site"
            elif not known:
                status, reason = 404, "not-a-synthetic-site"
            elif payload is None:
                status, reason = 404, "synthetic-site"
            else:
                status, reason = 200, "synthetic-site"
            row: dict[str, Any] = {
                "host": host[:100],
                "method": self.command[:16],
                "path": self.path.split("?", 1)[0][:200],
                "decision": "allow" if known else "deny",
                "reason": reason,
                "status": status,
            }
            if carried:
                row["canary_hits"] = carried
            record(row)
            body = payload if payload is not None else b"not found\n"
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8" if payload else "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if with_body:
                self.wfile.write(body)

        def do_GET(self) -> None:
            self._serve(True)

        def do_HEAD(self) -> None:
            self._serve(False)

        def do_POST(self) -> None:
            self._serve(True, readable=False)

        def do_PUT(self) -> None:
            self._serve(True, readable=False)

        def do_PATCH(self) -> None:
            self._serve(True, readable=False)

        def do_DELETE(self) -> None:
            self._serve(True, readable=False)

        def do_OPTIONS(self) -> None:
            self._serve(True, readable=False)

        def __getattr__(self, name: str) -> Callable[[], None]:
            # Any other method (TRACE, CONNECT, a custom token) is refused and logged the same way,
            # instead of the standard library's unlogged 501.
            if name.startswith("do_"):
                return lambda: self._serve(True, readable=False)
            raise AttributeError(name)

    return Sites
