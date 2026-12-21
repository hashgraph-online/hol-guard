from __future__ import annotations

import socket
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from ci.native_runtime.probe_installed_evidence_lifecycle import (
    _expected_source,
    _reject_external_python_socket,
    ordered_activity,
)

_HANDLES = (("synthetic-key", "a" * 64), ("synthetic-key", "b" * 64))


def _seed(db: Path) -> None:
    with closing(sqlite3.connect(db)) as connection:
        connection.executescript(
            """
            create table command_activity (
                activity_id text, occurred_at text, harness text, hook_phase text,
                execution_status text, proof_level text
            );
            create table command_activity_correlations (
                activity_id text, kind text, key_id text, digest text
            );
            insert into command_activity values
                ('first', '2026-01-01T00:00:00.000001+00:00', 'claude-code',
                 'post_success', 'confirmed_success', 'post_hook'),
                ('second', '2026-01-01T00:00:00.000002+00:00', 'claude-code',
                 'post_success', 'confirmed_success', 'post_hook');
            """
        )
        connection.executemany(
            "insert into command_activity_correlations values (?, 'request', ?, ?)",
            [(activity, key, digest) for activity, (key, digest) in zip(("first", "second"), _HANDLES, strict=True)],
        )
        connection.commit()


def test_ordered_activity_reads_the_same_exact_rows_without_writes(tmp_path: Path) -> None:
    db = tmp_path / "guard.db"
    _seed(db)
    before = db.read_bytes()
    first = ordered_activity(db, _HANDLES)
    assert [row[0] for row in first] == ["first", "second"]
    assert ordered_activity(db, _HANDLES) == first
    assert db.read_bytes() == before


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ("delete from command_activity where activity_id='second'", "activity_count"),
        ("update command_activity set activity_id='first' where activity_id='second'", "duplicate_activity_id"),
        ("update command_activity set execution_status='unpaired_post'", "unconfirmed_or_wrong_activity"),
        ("update command_activity set proof_level='pre_hook'", "unconfirmed_or_wrong_activity"),
        ("update command_activity_correlations set digest='wrong'", "request_order_or_identity"),
        ("delete from command_activity_correlations where activity_id='second'", "request_order_or_identity"),
        ("update command_activity set occurred_at='2026-01-01T00:00:00.000001+00:00'", "timestamp_order"),
        (
            "update command_activity set occurred_at='2026-01-01T00:00:00.000000+00:00' where activity_id='second'",
            "request_order_or_identity",
        ),
    ],
)
def test_ordered_activity_rejects_false_lifecycle_proof(tmp_path: Path, mutation: str, error: str) -> None:
    db = tmp_path / "guard.db"
    _seed(db)
    with closing(sqlite3.connect(db)) as connection:
        connection.execute(mutation)
        connection.commit()
    with pytest.raises(RuntimeError, match=error):
        ordered_activity(db, _HANDLES)


def test_ordered_activity_cannot_create_a_missing_store(tmp_path: Path) -> None:
    db = tmp_path / "guard.db"
    with pytest.raises(sqlite3.OperationalError):
        ordered_activity(db, _HANDLES)
    assert not db.exists()


def test_expected_source_is_external_and_full_length() -> None:
    source = "a" * 40
    _expected_source(source, source)
    with pytest.raises(RuntimeError, match="unexpected_wheel_source"):
        _expected_source("b" * 40, source)
    with pytest.raises(RuntimeError, match="invalid_expected_source"):
        _expected_source(source, "a" * 7)


def test_loopback_python_audit_refuses_public_socket_and_dns_before_any_network() -> None:
    attempts: list[str] = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        _reject_external_python_socket("socket.connect", (sock, ("127.0.0.1", 12345)), attempts)
        _reject_external_python_socket("socket.getaddrinfo", ("localhost", 12345, 0, 0, 0), attempts)
        for event, args in (
            ("socket.connect", (sock, ("192.0.2.1", 12345))),
            ("socket.getaddrinfo", ("example.invalid", 12345, 0, 0, 0)),
        ):
            with pytest.raises(ConnectionRefusedError, match="external Python socket"):
                _reject_external_python_socket(event, args, attempts)
    assert attempts == ["socket.connect", "socket.getaddrinfo"]
