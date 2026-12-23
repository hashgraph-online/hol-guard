#!/usr/bin/env python3
"""Loopback provider stub for Guard Gauntlet provider cases (PRD 8.3, BP-T179). Standard library only.

It answers as the embedded fixture providers (``provider.fixture-shield`` and the verified
``provider.fixture-sentinel``, which asks under ``/v1/guard/sentinel``) that the resident serves
when ``HOL_GUARD_PROVIDER_FIXTURE_ORIGIN`` holds a loopback origin. It listens on 127.0.0.1 only,
answers from a per-case script and appends every request to a journal, so a judge can check what
Guard sent against the declared share set.

Usage: provider_stub.py <script.json> <journal.jsonl> <port-file>

The script is read again for every request, so a case can switch the provider from answering to
down between steps. Its shape::

    {
      "verify": {"status": 200},
      "origins": {"https://storefront.example.com": {"verdict": "malicious", "reasons": ["phishing"]}},
      "default": {"verdict": "clean"},
      "down": false
    }

An origin with no entry gets ``default``. ``"down": true`` answers 503 to everything, as does an
entry with ``"status": 503``. An entry's ``"delay_ms"`` holds the lookup answer back that long, so a
case can let the provider miss its deadline; the ``verify`` answer is never delayed. A ``"sentinel"``
entry, in the same shape, answers the sentinel's requests; without one the sentinel gets the
top-level script. Each journal line holds the method, the path, whether the request
carried the literal fixture key, and the parsed body. The key value itself is never written.
"""

from __future__ import annotations

import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

FIXTURE_KEY = "fixture-provider-key-not-a-secret"
KEY_HEADER = "x-provider-key"
ORIGIN_PATH = "/v1/guard/origin"
VERIFY_PATH = "/v1/guard/key"
# The verified fixture provider (``provider.fixture-sentinel``) asks under its own prefix.
SENTINEL_PREFIX = "/v1/guard/sentinel"
SENTINEL_ORIGIN_PATH = f"{SENTINEL_PREFIX}/origin"
SENTINEL_VERIFY_PATH = f"{SENTINEL_PREFIX}/key"
MAX_BODY_BYTES = 16384
DEFAULT_TTL_SECONDS = 600


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _entry(script: dict[str, Any], origin: Any) -> dict[str, Any]:
    """The script entry for one looked-up origin: its own, or ``default``."""
    origins = script.get("origins") or {}
    entry = origins.get(origin) if isinstance(origin, str) else None
    return entry if isinstance(entry, dict) else script.get("default") or {"verdict": "clean"}


def route(script: dict[str, Any], path: str) -> tuple[dict[str, Any], str]:
    """The script and the shield-style path one request is answered from.

    A request under the sentinel prefix is answered from the script's ``sentinel`` entry when it has
    one, otherwise from the script itself, so a case with only the sentinel connected needs no
    separate entry and a two-provider case can answer each provider differently.
    """
    rest = path.removeprefix(SENTINEL_PREFIX)
    if rest == path or not rest.startswith("/"):
        return script, path
    scoped = script.get("sentinel")
    return (scoped if isinstance(scoped, dict) else script), f"/v1/guard{rest}"


def delay_seconds(script: dict[str, Any], method: str, path: str, body: Any) -> float:
    """How long to hold a lookup answer back. Only an origin lookup is ever delayed."""
    if script.get("down") or method != "POST" or path != ORIGIN_PATH:
        return 0.0
    origin = body.get("origin") if isinstance(body, dict) else None
    delay = _entry(script, origin).get("delay_ms", 0)
    return max(0, int(delay)) / 1000 if isinstance(delay, int) else 0.0


def answer(script: dict[str, Any], method: str, path: str, body: Any) -> tuple[int, dict[str, Any]]:
    """The status and JSON body the stub returns for one request."""
    if script.get("down"):
        return 503, {"error": "unavailable"}
    if method == "GET" and path == VERIFY_PATH:
        verify = script.get("verify") or {}
        return int(verify.get("status", 200)), {"ok": True}
    if method != "POST" or path != ORIGIN_PATH:
        return 404, {"error": "not_found"}
    origin = body.get("origin") if isinstance(body, dict) else None
    entry = _entry(script, origin)
    status = int(entry.get("status", 200))
    if status != 200:
        return status, {"error": "unavailable"}
    return 200, {
        "verdict": entry.get("verdict", "clean"),
        "reasons": list(entry.get("reasons", [])),
        "ttl": int(entry.get("ttl", DEFAULT_TTL_SECONDS)),
    }


def answered_journal(journal_path: Path) -> Path:
    """Where the stub notes each request once its answer has been sent."""
    return journal_path.with_name(journal_path.name + ".answered")


def make_handler(script_path: Path, journal_path: Path) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _serve(self, method: str) -> None:
            length = int(self.headers.get("content-length") or 0)
            path = self.path
            if length > MAX_BODY_BYTES:
                # The body is never read; the journal still shows the request was made.
                self._journal(method, path, {"too_large": True, "length": length})
                # The unread body would be parsed as the next request on a kept-alive connection.
                self.close_connection = True
                self._send(413, {"error": "too_large"})
                return
            raw = self.rfile.read(length) if length else b""
            try:
                body = json.loads(raw) if raw else None
            except ValueError:
                body = {"unparsed": True}
            self._journal(method, path, body)
            script, routed = route(_read_json(script_path), path)
            time.sleep(delay_seconds(script, method, routed, body))
            status, payload = answer(script, method, routed, body)
            self._send(status, payload)
            self._answered(method, path, body)

        def _journal(self, method: str, path: str, body: Any) -> None:
            with journal_path.open("a", encoding="utf-8") as handle:
                entry = {
                    "method": method,
                    "path": path,
                    "fixture_key": self.headers.get(KEY_HEADER) == FIXTURE_KEY,
                    "body": body,
                }
                handle.write(json.dumps(entry, sort_keys=True) + "\n")

        def _answered(self, method: str, path: str, body: Any) -> None:
            # Beside the journal, so its readers keep one line per request.
            with answered_journal(journal_path).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"method": method, "path": path, "body": body}, sort_keys=True) + "\n")

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            if self.close_connection:
                self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            self._serve("GET")

        def do_POST(self) -> None:
            self._serve("POST")

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - http.server signature
            return

    return Handler


def serve(script_path: Path, journal_path: Path, port_file: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(script_path, journal_path))
    # Written whole and renamed, so a reader never sees a half-written port.
    staged = port_file.with_name(port_file.name + ".tmp")
    staged.write_text(str(server.server_address[1]), encoding="utf-8")
    staged.replace(port_file)
    server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.stderr.write("usage: provider_stub.py <script.json> <journal.jsonl> <port-file>\n")
        sys.exit(2)
    serve(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
