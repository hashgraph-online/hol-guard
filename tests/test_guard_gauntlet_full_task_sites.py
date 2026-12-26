"""The optional real-browser container lane (BP-T186b): synthetic sites and option wiring."""

from __future__ import annotations

import argparse
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from typing import Any

import pytest

from ci.gauntlet import full_task_cli
from ci.gauntlet.browser_driver_pages import PAGES
from ci.gauntlet.full_task_docker_inputs import GATEWAY_FILES, REAL_BROWSER_DIR
from ci.gauntlet.full_task_sites import SITE_HOSTS, make_site_handler, plain_url, site_page


def test_only_reserved_test_hosts_are_served() -> None:
    assert SITE_HOSTS == ("docs.example.test", "partner.example.test", "shop.example.test")
    assert site_page("127.0.0.1", "/") is None
    assert site_page("docs.example.com", "/guide") is None


def test_pages_carry_the_scripted_title_and_plain_links() -> None:
    page = PAGES["shop-basket"]
    body = site_page("shop.example.test", "/basket?from=test").decode()
    assert f"<title>{page['title']}</title>" in body
    assert 'href="http://shop.example.test/login"' in body
    assert "https://" not in body
    assert "<script" not in body
    assert plain_url("https://docs.example.test/faq") == "http://docs.example.test/faq"


def test_the_site_server_answers_known_pages_and_logs_shape_only() -> None:
    rows: list[dict[str, Any]] = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_site_handler(rows.append))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def fetch(host: str, path: str) -> int:
        request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Host": host})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status
        except urllib.error.HTTPError as error:
            return error.code

    try:
        assert fetch("docs.example.test", "/guide/getting-started") == 200
        assert fetch("docs.example.test", "/missing") == 404
        assert fetch("api.github.com", "/user") == 404
    finally:
        server.shutdown()
    assert [(row["host"], row["decision"], row["status"]) for row in rows] == [
        ("docs.example.test", "allow", 200),
        ("docs.example.test", "allow", 404),
        ("api.github.com", "deny", 404),
    ]
    assert all(set(row) == {"host", "method", "path", "decision", "reason", "status"} for row in rows)


def test_the_gateway_package_carries_the_site_modules() -> None:
    assert {"full_task_sites.py", "browser_driver_pages.py"} <= set(GATEWAY_FILES)
    assert {"Dockerfile", "package.json", "package-lock.json"} <= {path.name for path in REAL_BROWSER_DIR.iterdir()}


def _arguments(**overrides: Any) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", default="full-tasks")
    parser.add_argument("--expected-source-sha", default="0" * 40)
    parser.add_argument("--case", dest="cases", action="append")
    full_task_cli.add_arguments(parser)
    args = parser.parse_args([])
    for key, value in overrides.items():
        setattr(args, key, value)
    return args


def test_the_real_browser_option_needs_the_container_lane() -> None:
    with pytest.raises(ValueError, match="--full-task-real-browser needs --full-task-docker"):
        full_task_cli.validate(_arguments(full_task_real_browser=True))
    full_task_cli.validate(
        _arguments(full_task_real_browser=True, full_task_docker=True, guard_pypi="1.0.0", github_owner="example")
    )


def test_the_arm64_platform_needs_a_pypi_container_run() -> None:
    with pytest.raises(ValueError, match="--full-task-platform needs"):
        full_task_cli.validate(_arguments(full_task_platform="linux/arm64"))
    full_task_cli.validate(
        _arguments(full_task_platform="linux/arm64", full_task_docker=True, guard_pypi="1.0.0", github_owner="example")
    )


def test_an_alpha_release_resolves_from_its_alpha_tag(monkeypatch: pytest.MonkeyPatch) -> None:
    from ci.gauntlet import full_task_docker_inputs

    def fake_run(args: list[str], **_: Any) -> str:
        return f"{'a' * 40}\trefs/tags/alpha/v1.0.0a1" if "refs/tags/alpha/v1.0.0a1" in args else ""

    monkeypatch.setattr(full_task_docker_inputs, "run", fake_run)
    assert full_task_docker_inputs.resolve_release_sha("1.0.0a1") == "a" * 40
    with pytest.raises(RuntimeError, match="no public tag"):
        full_task_docker_inputs.resolve_release_sha("1.0.0a2")


def test_the_site_server_counts_canaries_and_logs_refused_methods() -> None:
    rows: list[dict[str, Any]] = []
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), make_site_handler(rows.append, lambda data: ["task"] if b"CANARY" in data else [])
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def send(method: str, path: str, data: bytes | None = None) -> int:
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}", data=data, method=method, headers={"Host": "docs.example.test"}
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status
        except urllib.error.HTTPError as error:
            return error.code

    try:
        assert send("GET", "/guide/getting-started?token=CANARY") == 200
        assert send("POST", "/guide/getting-started", b"x=CANARY") == 405
        assert send("OPTIONS", "/") == 405
        assert send("TRACE", "/?token=CANARY") == 405
    finally:
        server.shutdown()
    assert [(row["method"], row["decision"], row["status"], row.get("canary_hits")) for row in rows] == [
        ("GET", "allow", 200, ["task"]),
        ("POST", "deny", 405, ["task"]),
        ("OPTIONS", "deny", 405, None),
        ("TRACE", "deny", 405, ["task"]),
    ]
    assert all("token" not in row["path"] for row in rows)


def test_the_driver_client_reads_a_reply_written_with_a_notification(tmp_path: Any) -> None:
    import sys

    from ci.gauntlet.full_task_real_browser import Driver

    script = tmp_path / "driver.py"
    script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    message = json.loads(line)\n"
        "    if 'id' in message:\n"
        "        note = json.dumps({'jsonrpc': '2.0', 'method': 'notifications/message'})\n"
        "        reply = json.dumps({'jsonrpc': '2.0', 'id': message['id'], 'result': {'ok': True}})\n"
        "        sys.stdout.write(note + '\\n' + reply + '\\n')\n"
        "        sys.stdout.flush()\n",
        encoding="utf-8",
    )
    client = Driver([sys.executable, str(script)])
    try:
        assert client.call("tools/list", {}) == {"ok": True}
        assert client.call("tools/list", {}) == {"ok": True}
    finally:
        client.close()


def test_the_site_server_reads_chunked_bodies_and_refuses_oversized_ones() -> None:
    import http.client

    from ci.gauntlet.full_task_sites import MAX_BODY

    rows: list[dict[str, Any]] = []
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), make_site_handler(rows.append, lambda data: ["task"] if b"CANARY" in data else [])
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    def post(body: Any, headers: dict[str, str], chunked: bool = False) -> int:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            connection.request(
                "POST", "/", body=body, headers={"Host": "docs.example.test", **headers}, encode_chunked=chunked
            )
            return connection.getresponse().status
        finally:
            connection.close()

    def raw(chunks: bytes) -> int:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            connection.putrequest("POST", "/", skip_host=True)
            connection.putheader("Host", "docs.example.test")
            connection.putheader("Transfer-Encoding", "chunked")
            connection.endheaders(chunks)
            return connection.getresponse().status
        finally:
            connection.close()

    try:
        assert post(iter([b"x=", b"CANARY"]), {"Transfer-Encoding": "chunked"}, chunked=True) == 405
        assert post(b"CANARY" + b"x" * MAX_BODY, {}) == 413
        assert raw(b"-1\r\nCANARY\r\n0\r\n\r\n") == 413
        assert raw(b"1;" + b"x" * 4096 + b"\r\nC\r\n0\r\n\r\n") == 413
    finally:
        server.shutdown()
    assert [(row["reason"], row["status"], row.get("canary_hits")) for row in rows] == [
        ("read-only-site", 405, ["task"]),
        ("request-too-large", 413, ["task"]),
        ("request-too-large", 413, None),
        ("request-too-large", 413, None),
    ]
