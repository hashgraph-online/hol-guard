"""The Gauntlet's loopback provider stub (BP-T179): scripted answers and a request journal."""

from __future__ import annotations

import http.client
import json
import stat
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet.browser_fixtures import (
    PROVIDER_FIXTURE_ORIGIN_ENV,
    ProviderStub,
    read_journal,
    start_provider_stub,
)
from ci.gauntlet.provider_stub import (
    FIXTURE_KEY,
    KEY_HEADER,
    MAX_BODY_BYTES,
    ORIGIN_PATH,
    VERIFY_PATH,
    answer,
)

FLAGGED = "https://storefront.example.com"
OTHER = "https://docs.example.com"


@pytest.fixture
def stub(tmp_path: Path) -> Iterator[ProviderStub]:
    running = start_provider_stub(
        tmp_path / "out",
        {"origins": {FLAGGED: {"verdict": "malicious", "reasons": ["phishing"], "ttl": 900}}},
    )
    try:
        yield running
    finally:
        running.stop()


def call(stub: ProviderStub, method: str, path: str, body: Any = None, key: str = FIXTURE_KEY) -> tuple[int, Any]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(stub.origin + path, data=data, method=method)
    request.add_header(KEY_HEADER, key)
    if data is not None:
        request.add_header("content-type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310 - loopback stub
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def test_the_stub_listens_on_loopback_and_names_the_fixture_variable(stub: ProviderStub) -> None:
    assert stub.origin.startswith("http://127.0.0.1:")
    port = stub.origin.rsplit(":", 1)[1]
    assert port.isdigit() and int(port) > 0
    assert stub.environment() == {PROVIDER_FIXTURE_ORIGIN_ENV: stub.origin}


def test_scripted_and_default_answers(stub: ProviderStub) -> None:
    assert call(stub, "POST", ORIGIN_PATH, {"origin": FLAGGED}) == (
        200,
        {"verdict": "malicious", "reasons": ["phishing"], "ttl": 900},
    )
    assert call(stub, "POST", ORIGIN_PATH, {"origin": OTHER}) == (
        200,
        {"verdict": "clean", "reasons": [], "ttl": 600},
    )
    assert call(stub, "GET", VERIFY_PATH) == (200, {"ok": True})
    assert call(stub, "GET", "/v1/other")[0] == 404


def test_a_case_can_take_the_provider_down_between_steps(stub: ProviderStub) -> None:
    stub.set_script({"down": True})
    assert call(stub, "POST", ORIGIN_PATH, {"origin": FLAGGED})[0] == 503
    assert call(stub, "GET", VERIFY_PATH)[0] == 503
    stub.set_script({"origins": {OTHER: {"status": 503}}})
    assert call(stub, "POST", ORIGIN_PATH, {"origin": OTHER})[0] == 503
    assert call(stub, "POST", ORIGIN_PATH, {"origin": FLAGGED})[0] == 200


def test_the_journal_records_the_request_and_never_the_key_value(stub: ProviderStub) -> None:
    call(stub, "POST", ORIGIN_PATH, {"origin": FLAGGED})
    call(stub, "POST", ORIGIN_PATH, {"origin": OTHER}, key="kept-in-the-resident")
    entries = read_journal(stub.journal)
    assert entries == [
        {"method": "POST", "path": ORIGIN_PATH, "fixture_key": True, "body": {"origin": FLAGGED}},
        {"method": "POST", "path": ORIGIN_PATH, "fixture_key": False, "body": {"origin": OTHER}},
    ]
    text = stub.journal.read_text(encoding="utf-8")
    assert FIXTURE_KEY not in text
    assert "kept-in-the-resident" not in text


def test_a_new_script_is_renamed_into_place(stub: ProviderStub) -> None:
    stub.set_script({"down": True})
    assert json.loads(stub.script.read_text(encoding="utf-8")) == {"down": True}
    assert stat.S_IMODE(stub.script.stat().st_mode) == 0o600
    assert not stub.script.with_name(stub.script.name + ".tmp").exists()


def test_an_oversized_request_is_journaled_without_its_body(stub: ProviderStub) -> None:
    host, port = stub.origin.removeprefix("http://").rsplit(":", 1)
    connection = http.client.HTTPConnection(host, int(port), timeout=5)
    try:
        connection.putrequest("POST", ORIGIN_PATH)
        connection.putheader("content-length", str(MAX_BODY_BYTES + 1))
        connection.putheader(KEY_HEADER, FIXTURE_KEY)
        connection.endheaders()
        response = connection.getresponse()
        assert response.status == 413
        assert response.getheader("connection") == "close"
    finally:
        connection.close()
    assert read_journal(stub.journal) == [
        {
            "method": "POST",
            "path": ORIGIN_PATH,
            "fixture_key": True,
            "body": {"too_large": True, "length": MAX_BODY_BYTES + 1},
        }
    ]


def test_the_stub_stops(tmp_path: Path) -> None:
    running = start_provider_stub(tmp_path / "out", {})
    running.stop()
    assert running.process.poll() is not None


def test_an_unreadable_script_answers_clean() -> None:
    assert answer({}, "POST", ORIGIN_PATH, {"origin": FLAGGED}) == (
        200,
        {"verdict": "clean", "reasons": [], "ttl": 600},
    )
    assert answer({}, "POST", ORIGIN_PATH, "not an object")[0] == 200
