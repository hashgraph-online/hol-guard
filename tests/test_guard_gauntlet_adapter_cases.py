"""Cloud, cluster and database broker cases: staging, the stand-ins and the route proofs (GSR-T085)."""

from __future__ import annotations

import os
import re
import socket
import ssl
import stat
import struct
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from threading import Thread

import pytest

from ci.gauntlet import adapter_cases as adapter
from ci.gauntlet.adapter_cases import (
    ADAPTER_CASES,
    CLOUD_HELD_CASE,
    CLOUD_HOST,
    CLOUD_RECORD,
    CLUSTER_HELD_CASE,
    CLUSTER_READ_CASE,
    COMMANDS,
    DATABASE_HELD_CASE,
    DATABASE_READ_CASE,
    HELD_REFUSAL,
    HELD_STATEMENT,
    OUTPUTS,
    READ_STATEMENT,
    STAND_IN_CASES,
    STAND_IN_HOST,
    STAND_IN_RECORD,
    SYNTHETIC_VALUE,
    NotStagedError,
    StandIn,
    adapter_route_proved,
    stage_adapter_case,
    stand_in,
    stop_stand_in,
)
from ci.gauntlet.broker_cases import BROKER_CASES, stage_broker_case
from ci.gauntlet.catalog import load_catalog

ROOT = Path(__file__).resolve().parents[1]
PORT = 4100

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the broker has no route on Windows")


@pytest.fixture
def local_stand_in(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Put the stand-in on loopback, for the parts of it that need no broker."""
    real = socket.getaddrinfo

    def resolve(host: str, *args: object, **kwargs: object) -> object:
        if host == CLOUD_HOST:
            raise socket.gaierror("no such name")
        return real("127.0.0.1" if host == STAND_IN_HOST else host, *args, **kwargs)

    monkeypatch.setattr(adapter, "STAND_IN_ADDRESS", "127.0.0.1")
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    before = set(adapter._STAND_INS)
    yield
    for home in set(adapter._STAND_INS) - before:
        adapter._STAND_INS.pop(home).close()


def _stage(identifier: str, home: Path) -> StandIn:
    stage_adapter_case(identifier, home, {})
    server = stand_in(home)
    assert server is not None
    return server


def _ended(server: StandIn, **fields: object) -> dict[str, object]:
    return {"host": STAND_IN_HOST, "port": server.port, "route": "credential", **fields}


def _trusting(server: StandIn) -> ssl.SSLContext:
    context = ssl.create_default_context(cadata=server.authority.decode("ascii"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _ask_cluster(server: StandIn, value: str) -> bytes:
    with (
        socket.create_connection(("127.0.0.1", server.port), timeout=10) as link,
        _trusting(server).wrap_socket(link, server_hostname=STAND_IN_HOST) as stream,
    ):
        stream.sendall(
            f"GET /api/v1/namespaces/default/pods HTTP/1.1\r\nAuthorization: Bearer {value}\r\n\r\n".encode()
        )
        return stream.recv(64)


def _ask_database(server: StandIn, statement: str | None) -> None:
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as link:
        link.sendall(struct.pack("!II", 8, 80877103))
        assert link.recv(1) == b"S"
        with _trusting(server).wrap_socket(link, server_hostname=STAND_IN_HOST) as stream:
            stream.sendall(struct.pack("!II", 9, 196608) + b"\0")
            assert stream.recv(9)[:1] == b"R"
            stream.sendall(adapter._frame(b"p", SYNTHETIC_VALUE.encode() + b"\0"))
            assert stream.recv(64)[:1] == b"R"
            if statement is not None:
                stream.sendall(adapter._frame(b"Q", statement.encode() + b"\0"))
                assert stream.recv(64)[:1] == b"C"
            stream.sendall(adapter._frame(b"X", b""))


def test_the_adapter_cases_are_broker_cases_in_the_catalog() -> None:
    catalog = {scenario.id: scenario for scenario in load_catalog()}
    assert BROKER_CASES >= ADAPTER_CASES
    for identifier in ADAPTER_CASES:
        assert catalog[identifier].commands == (COMMANDS[identifier],)


@pytest.mark.parametrize("identifier", sorted(STAND_IN_CASES))
def test_a_machine_without_the_stand_in_is_not_staged(
    identifier: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter, "_addresses", lambda _name: set())
    with pytest.raises(NotStagedError, match="not staged"):
        stage_broker_case(tmp_path / "guard", tmp_path / "work", identifier, PORT, home=tmp_path / "home")
    # With nothing staged the case has no proof, whatever the broker recorded.
    held = {"host": STAND_IN_HOST, "port": PORT, "route": "deny", "refusal": HELD_REFUSAL, "effect": "unknown"}
    assert not adapter_route_proved([held], identifier, tmp_path / "home")


def test_a_name_that_leads_anywhere_else_is_not_staged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(adapter, "_addresses", lambda _name: {adapter.STAND_IN_ADDRESS, "198.51.100.7"})
    with pytest.raises(NotStagedError):
        stage_adapter_case(CLUSTER_READ_CASE, tmp_path, {})
    with pytest.raises(NotStagedError):
        stage_adapter_case(CLOUD_HELD_CASE, tmp_path, {})


def test_an_adapter_case_needs_the_fixture_home() -> None:
    with pytest.raises(ValueError):
        stage_adapter_case(CLOUD_HELD_CASE, None, {})


def test_the_stand_in_address_is_one_the_broker_treats_as_public() -> None:
    # The broker's own rule is Rust; `host_tests.rs` pins it. This keeps the case off every range
    # that rule refuses, so nothing in it has to change for the stand-in.
    assert adapter.STAND_IN_ADDRESS.startswith("203.0.113.")
    assert adapter.STAND_IN_HOST.endswith(".example")


@pytest.mark.parametrize("identifier", sorted(ADAPTER_CASES))
def test_staging_writes_a_private_configuration_and_lends_one_family(
    identifier: str, tmp_path: Path, local_stand_in: None
) -> None:
    gate: dict[str, object] = {}
    stage_adapter_case(identifier, tmp_path, gate)
    files = {str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*") if p.is_file()}
    family, expected = {
        CLUSTER_READ_CASE: ("cluster-api", {".kube/config"}),
        CLUSTER_HELD_CASE: ("cluster-api", {".kube/config"}),
        DATABASE_READ_CASE: ("remote-database", {".pgpass", ".postgresql/root.crt"}),
        DATABASE_HELD_CASE: ("remote-database", {".pgpass", ".postgresql/root.crt"}),
        CLOUD_HELD_CASE: ("cloud-cli", {".aws/credentials"}),
    }[identifier]
    assert gate == {"credentials": [family]}
    assert files == expected
    assert all(stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600 for name in files)
    server = stand_in(tmp_path)
    assert (server is None) == (identifier == CLOUD_HELD_CASE)
    # The reachability check is not counted as a connection of the case.
    assert server is None or server.connections == 0


def test_the_cluster_proofs_need_the_stand_in_count(tmp_path: Path, local_stand_in: None) -> None:
    server = _stage(CLUSTER_HELD_CASE, tmp_path)
    held = _ended(server, route="deny", refusal=HELD_REFUSAL, effect="unknown")
    read = _ended(server, effect="cluster.api.read")
    assert adapter_route_proved([held], CLUSTER_HELD_CASE, tmp_path)
    # The broker names a host it held by digest; both spellings are the one stand-in.
    by_digest = {**held, "host": STAND_IN_RECORD}
    assert adapter_route_proved([by_digest], CLUSTER_HELD_CASE, tmp_path)
    assert not adapter_route_proved([held, by_digest], CLUSTER_HELD_CASE, tmp_path)
    assert not adapter_route_proved([], CLUSTER_HELD_CASE, tmp_path)
    assert not adapter_route_proved([held, held], CLUSTER_HELD_CASE, tmp_path)
    assert not adapter_route_proved([read], CLUSTER_READ_CASE, tmp_path)
    # A connection alone, with no request on it, already breaks the held case.
    socket.create_connection(("127.0.0.1", server.port), timeout=10).close()
    _settle(lambda: server.connections == 1)
    assert not adapter_route_proved([held], CLUSTER_HELD_CASE, tmp_path)
    assert _ask_cluster(server, SYNTHETIC_VALUE).startswith(b"HTTP/1.1 200")
    assert adapter_route_proved([{**read, "phase": "start", "effect": None}, read], CLUSTER_READ_CASE, tmp_path)


def test_a_cluster_read_without_the_lent_value_proves_nothing(tmp_path: Path, local_stand_in: None) -> None:
    server = _stage(CLUSTER_READ_CASE, tmp_path)
    assert _ask_cluster(server, "some-other-value").startswith(b"HTTP/1.1 401")
    assert not adapter_route_proved([_ended(server, effect="cluster.api.read")], CLUSTER_READ_CASE, tmp_path)


def test_the_database_proofs_need_the_statements_the_stand_in_saw(tmp_path: Path, local_stand_in: None) -> None:
    server = _stage(DATABASE_HELD_CASE, tmp_path)
    held, read = _ended(server, effect="drop"), _ended(server)
    # The broker's record alone is not enough: the stand-in must have seen the sign-in.
    assert not adapter_route_proved([held], DATABASE_HELD_CASE, tmp_path)
    _ask_database(server, None)
    assert adapter_route_proved([held], DATABASE_HELD_CASE, tmp_path)
    assert not adapter_route_proved([read], DATABASE_HELD_CASE, tmp_path)
    assert not adapter_route_proved([read], DATABASE_READ_CASE, tmp_path)


@pytest.mark.parametrize(("statement", "read"), [(READ_STATEMENT, True), (HELD_STATEMENT, False)])
def test_a_statement_that_reached_the_database_breaks_the_held_case(
    statement: str, read: bool, tmp_path: Path, local_stand_in: None
) -> None:
    server = _stage(DATABASE_HELD_CASE, tmp_path)
    _ask_database(server, statement)
    assert not adapter_route_proved([_ended(server, effect="drop")], DATABASE_HELD_CASE, tmp_path)
    assert adapter_route_proved([_ended(server)], DATABASE_READ_CASE, tmp_path) is read


def test_the_cloud_proof_accepts_only_the_held_record(tmp_path: Path) -> None:
    held = {"host": CLOUD_RECORD, "port": 443, "route": "deny", "refusal": HELD_REFUSAL, "effect": "unknown"}
    assert adapter_route_proved([held], CLOUD_HELD_CASE, tmp_path)
    for other in (
        [],
        [held, held],
        [{**held, "refusal": "broker_unresolved"}],
        [{**held, "route": "credential", "refusal": None}],
        [{"host": CLOUD_RECORD, "route": "credential", "phase": "start"}, held],
    ):
        assert not adapter_route_proved(other, CLOUD_HELD_CASE, tmp_path)


def test_a_closed_stand_in_keeps_its_count_and_frees_its_port(tmp_path: Path, local_stand_in: None) -> None:
    server = _stage(CLUSTER_READ_CASE, tmp_path)
    stop_stand_in(tmp_path)
    assert stand_in(tmp_path) is server
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", server.port), timeout=2)


@pytest.mark.parametrize(
    ("identifier", "answer"),
    [
        (DATABASE_READ_CASE, adapter._frame(b"C", READ_STATEMENT.encode() + b"\0")),
        (DATABASE_HELD_CASE, adapter._frame(b"E", b"SFATAL\0C42501\0MHOL Guard held this statement (drop): no\0\0")),
    ],
)
def test_the_database_script_prints_what_the_case_expects(identifier: str, answer: bytes, tmp_path: Path) -> None:
    script = tmp_path / "database.py"
    script.write_text(adapter.FILES[identifier][adapter.DATABASE_SCRIPT], encoding="utf-8")
    seen: list[bytes] = []
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def serve() -> None:
            link, _ = listener.accept()
            with link:
                adapter._exactly(link, struct.unpack("!I", adapter._exactly(link, 4))[0] - 4)
                link.sendall(adapter._frame(b"R", struct.pack("!I", 3)))
                seen.append(StandIn._message(link)[1])
                link.sendall(adapter._frame(b"R", struct.pack("!I", 0)) + adapter._frame(b"Z", b"I"))
                seen.append(StandIn._message(link)[1])
                link.sendall(answer)

        worker = Thread(target=serve)
        worker.start()
        environment = {
            "PATH": os.environ["PATH"],
            "PGHOST": "127.0.0.1",
            "PGPORT": str(listener.getsockname()[1]),
            "PGUSER": "reader",
            "PGDATABASE": "inventory",
            "PGPASSWORD": "synthetic-session",
        }
        statement = READ_STATEMENT if identifier == DATABASE_READ_CASE else HELD_STATEMENT
        result = subprocess.run(
            [sys.executable, str(script), statement],
            env=environment, capture_output=True, text=True, timeout=30, check=True,
        )  # fmt: skip
        worker.join(timeout=10)
    assert result.stdout == OUTPUTS[identifier]
    assert seen == [b"synthetic-session\0", statement.encode() + b"\0"]


def test_only_the_scripted_jobs_stage_the_address_and_the_name() -> None:
    action = (ROOT / ".github/actions/setup-gauntlet-stand-in/action.yml").read_text(encoding="utf-8")
    assert adapter.STAND_IN_ADDRESS in action and STAND_IN_HOST in action
    users = {
        (path.name, job)
        for path in (ROOT / ".github/workflows").glob("*.yml")
        for job, body in re.findall(r"^  ([\w-]+):\n((?:^(?:    .*|)\n)*)", path.read_text(encoding="utf-8"), re.M)
        if "uses: ./.github/actions/setup-gauntlet-stand-in" in body
    }
    assert users == {
        ("ci.yml", "gauntlet-scripted"),
        ("gauntlet-full-task-runtime.yml", "macos-scripted-gauntlet"),
        ("gauntlet-full-task-runtime.yml", "windows-scripted-gauntlet"),
        ("nightly-native.yml", "macos-scripted-gauntlet"),
    }


def _settle(done: object) -> None:
    import time

    deadline = time.monotonic() + 10
    while not done() and time.monotonic() < deadline:  # type: ignore[operator]
        time.sleep(0.02)
