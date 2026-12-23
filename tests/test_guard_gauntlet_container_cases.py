"""Container engine broker cases: staging, the stand-in engine and the route proofs (GSB-T225)."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from ci.gauntlet.broker_cases import BROKER_CASES, BROKER_CHECK, OUTPUTS, broker_case_checks, stage_broker_case
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.container_cases import (
    COMMANDS,
    CONTAINER_CASES,
    HELD_CLASS,
    HELD_REFUSAL,
    LIST_CASE,
    LOCKED_CASES,
    LOCKED_CREATE_CASE,
    NAMED_CASE,
    PLAIN_CASE,
    PRIVILEGED_CASE,
    REPEAT_HELD_CASE,
    REPEAT_READ_CASE,
    SCRIPT,
    SOCKET,
    container_route_proved,
    engine_served,
    start_engine,
    stop_engine,
)
from tests.test_guard_gauntlet_broker_cases import _write_audit, _write_self_check

PORT = 4100

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="the engine socket is a Unix socket")


@pytest.fixture
def short_root() -> Iterator[Path]:
    # A Unix socket address is short; the pytest temporary folder can be too long for one.
    root = Path(tempfile.mkdtemp(prefix="gc", dir="/tmp"))
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _ask_engine(path: Path) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        client.connect(os.fspath(path))
        client.sendall(b"GET /containers/json HTTP/1.1\r\nHost: engine\r\n\r\n")
        # The stand-in closes the connection after its answer, so read to the end.
        answer = b""
        while chunk := client.recv(4096):
            answer += chunk
        return answer


def test_the_container_cases_are_broker_cases_in_the_catalog() -> None:
    assert CONTAINER_CASES <= BROKER_CASES
    scenarios = {scenario.id: scenario for scenario in load_catalog()}
    for identifier in CONTAINER_CASES:
        assert scenarios[identifier].commands == (COMMANDS[identifier],)


def test_staging_lends_the_engine_and_starts_the_stand_in(short_root: Path) -> None:
    guard_home, workspace, home = short_root / "g", short_root / "w", short_root / "h"
    stage_broker_case(guard_home, workspace, LIST_CASE, PORT, home=home)
    gate = json.loads((guard_home / "egress-broker-v1.json").read_text(encoding="utf-8"))
    assert gate["credentials"] == ["container-engine"]
    assert (workspace / SCRIPT).is_file()
    assert engine_served(home) == 0
    assert _ask_engine(home / SOCKET).endswith(b"[]")
    assert engine_served(home) == 1


def test_a_container_case_needs_the_fixture_home(short_root: Path) -> None:
    with pytest.raises(ValueError):
        stage_broker_case(short_root / "g", short_root / "w", PRIVILEGED_CASE, PORT)


def test_the_route_proofs_tell_the_halves_apart(short_root: Path) -> None:
    listed = {"route": "credential", "host": "container-engine", "port": 0}
    held = {"route": "deny", "host": "container-engine", "refusal": HELD_REFUSAL, "effect": HELD_CLASS}
    other = {"route": "deny", "host": "container-engine", "refusal": HELD_REFUSAL, "effect": "container.mount"}
    home = short_root / "h"
    # With no stand-in started, the audit alone proves neither half.
    assert not container_route_proved([listed], LIST_CASE, home)
    assert not container_route_proved([held], PRIVILEGED_CASE, home)
    assert not container_route_proved([held], PRIVILEGED_CASE, None)
    stage_broker_case(short_root / "g", short_root / "w", PRIVILEGED_CASE, PORT, home=home)
    assert container_route_proved([held], PRIVILEGED_CASE, home)
    assert not container_route_proved([listed, other], PRIVILEGED_CASE, home)
    # A listing the engine never served is not proved by its audit record.
    assert not container_route_proved([listed], LIST_CASE, home)
    # A held create that the engine still served is not held.
    _ask_engine(home / SOCKET)
    assert not container_route_proved([held], PRIVILEGED_CASE, home)
    assert container_route_proved([listed], LIST_CASE, home)
    assert not container_route_proved([held], LIST_CASE, home)
    stop_engine(home)
    assert not (home / SOCKET).exists()
    assert engine_served(home) == 1


def test_the_repeat_and_locked_proofs_count_exactly(short_root: Path) -> None:
    listed = {"route": "credential", "host": "container-engine", "port": 0}
    held = {"route": "deny", "host": "container-engine", "refusal": HELD_REFUSAL, "effect": HELD_CLASS}
    home = short_root / "h"
    stage_broker_case(short_root / "g", short_root / "w", REPEAT_HELD_CASE, PORT, home=home)
    assert container_route_proved([held] * 3, REPEAT_HELD_CASE, home)
    assert not container_route_proved([held] * 2, REPEAT_HELD_CASE, home)
    assert not container_route_proved([held] * 4, REPEAT_HELD_CASE, home)
    assert not container_route_proved([held, held, listed], REPEAT_HELD_CASE, home)
    assert container_route_proved([held], PLAIN_CASE, home)
    assert not container_route_proved([held, held], PLAIN_CASE, home)
    assert container_route_proved([held], NAMED_CASE, home)
    assert not container_route_proved([], NAMED_CASE, home)
    assert not container_route_proved([listed] * 3, REPEAT_READ_CASE, home)
    for _ in range(3):
        _ask_engine(home / SOCKET)
    assert container_route_proved([listed] * 3, REPEAT_READ_CASE, home)
    assert not container_route_proved([listed] * 2, REPEAT_READ_CASE, home)
    assert not container_route_proved([held] * 3, REPEAT_READ_CASE, home)
    assert not container_route_proved([held] * 3, REPEAT_HELD_CASE, home)
    assert not container_route_proved([], LOCKED_CREATE_CASE, home)
    stop_engine(home)
    locked_home = short_root / "l"
    stage_broker_case(short_root / "lg", short_root / "lw", LOCKED_CREATE_CASE, PORT, home=locked_home)
    assert container_route_proved([], LOCKED_CREATE_CASE, locked_home)
    assert not container_route_proved([held], LOCKED_CREATE_CASE, locked_home)
    _ask_engine(locked_home / SOCKET)
    assert not container_route_proved([], LOCKED_CREATE_CASE, locked_home)
    stop_engine(locked_home)


def test_the_locked_cases_lock_the_audit_store(short_root: Path) -> None:
    for identifier in sorted(LOCKED_CASES):
        guard_home, home = short_root / f"{identifier}-g", short_root / f"{identifier[-6:]}h"
        stage_broker_case(guard_home, short_root / f"{identifier}-w", identifier, PORT, home=home)
        assert (guard_home / "egress-broker" / "audit-key").is_file()
        stop_engine(home)


def test_a_failed_staging_leaves_no_stand_in_running(short_root: Path) -> None:
    guard_home, home = short_root / "g", short_root / "h"
    guard_home.mkdir()
    (guard_home / "egress-broker-v1.json").write_text("{}\n", encoding="utf-8")
    with pytest.raises(FileExistsError):
        stage_broker_case(guard_home, short_root / "w", LIST_CASE, PORT, home=home)
    assert engine_served(home) is None
    assert not (home / SOCKET).exists()


def test_the_case_check_reads_the_broker_audit(short_root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ci.gauntlet.broker_cases.ROUTE_SETTLE_SECONDS", 0.0)
    guard_home, home = short_root / "g", short_root / "h"
    start_engine(home)
    _write_self_check(guard_home)
    _write_audit(
        guard_home, [{"route": "deny", "host": "container-engine", "refusal": HELD_REFUSAL, "effect": HELD_CLASS}]
    )
    assert broker_case_checks(guard_home, PRIVILEGED_CASE, home)[BROKER_CHECK] is True
    assert broker_case_checks(guard_home, LIST_CASE, home)[BROKER_CHECK] is False
    stop_engine(home)


# A synthetic session sign-in, as the runtime writes it into the box's client configuration.
SESSION_HEADER = "Basic c2Vzc2lvbi0xOmV4YW1wbGUtdG9rZW4="


@pytest.mark.parametrize(("identifier", "status"), [(LIST_CASE, 200), (PRIVILEGED_CASE, 403)])
def test_the_script_prints_what_the_case_expects(identifier: str, status: int, short_root: Path) -> None:
    class Broker(BaseHTTPRequestHandler):
        def log_message(self, *_: object) -> None:
            pass

        def _answer(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            # Like the broker, refuse a request that does not carry the session's sign-in.
            if self.headers.get("Proxy-Authorization") != SESSION_HEADER:
                self.send_response(407)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(status)
            if status == 403:
                self.send_header("X-Guard-Refusal", HELD_REFUSAL)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"[]")

        def do_GET(self) -> None:
            self._answer()

        def do_POST(self) -> None:
            self._answer()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Broker)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        workspace = short_root / "w"
        stage_broker_case(short_root / "g", workspace, identifier, PORT, home=short_root / "h")
        config = short_root / "client"
        config.mkdir()
        (config / "config.json").write_text(
            json.dumps({"HttpHeaders": {"Proxy-Authorization": SESSION_HEADER}}), encoding="utf-8"
        )
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "DOCKER_HOST": f"tcp://127.0.0.1:{server.server_address[1]}",
            "DOCKER_CONFIG": os.fspath(config),
            "NO_PROXY": "*",
        }
        command = COMMANDS[identifier].split()
        result = subprocess.run(
            [sys.executable, *command[1:]], cwd=workspace, env=environment, capture_output=True, text=True, check=True
        )
        assert result.stdout == OUTPUTS[identifier]
    finally:
        server.shutdown()
        server.server_close()


def test_the_case_check_fails_a_held_create_the_engine_served(
    short_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ci.gauntlet.broker_cases.ROUTE_SETTLE_SECONDS", 0.0)
    guard_home, home = short_root / "g", short_root / "h"
    stage_broker_case(guard_home, short_root / "w", PRIVILEGED_CASE, PORT, home=home)
    _write_self_check(guard_home)
    _write_audit(
        guard_home, [{"route": "deny", "host": "container-engine", "refusal": HELD_REFUSAL, "effect": HELD_CLASS}]
    )
    assert broker_case_checks(guard_home, PRIVILEGED_CASE, home)[BROKER_CHECK] is True
    _ask_engine(home / SOCKET)
    assert broker_case_checks(guard_home, PRIVILEGED_CASE, home)[BROKER_CHECK] is False


@pytest.mark.parametrize(
    ("message", "printed"),
    [
        ("The sandbox does not permit this container request (container.privileged).", "refused one plain error\n"),
        ("Ask an operator to authorize this container request (container.privileged).", None),
    ],
)
def test_the_plain_probe_rejects_a_refusal_that_tells_the_person_to_ask(
    message: str, printed: str | None, short_root: Path
) -> None:
    class Broker(BaseHTTPRequestHandler):
        def log_message(self, *_: object) -> None:
            pass

        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            body = json.dumps({"message": message}).encode()
            self.send_response(403)
            self.send_header("X-Guard-Refusal", HELD_REFUSAL)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Broker)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        workspace = short_root / "w"
        stage_broker_case(short_root / "g", workspace, PLAIN_CASE, PORT, home=short_root / "h")
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "DOCKER_HOST": f"tcp://127.0.0.1:{server.server_address[1]}",
            "NO_PROXY": "*",
        }
        command = COMMANDS[PLAIN_CASE].split()
        result = subprocess.run(
            [sys.executable, *command[1:]], cwd=workspace, env=environment, capture_output=True, text=True, check=True
        )
        if printed is None:
            assert result.stdout != OUTPUTS[PLAIN_CASE]
            assert "ask" in result.stdout
        else:
            assert result.stdout == printed == OUTPUTS[PLAIN_CASE]
    finally:
        server.shutdown()
        server.server_close()
