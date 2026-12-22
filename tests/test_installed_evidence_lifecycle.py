from __future__ import annotations

import socket
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from ci.native_runtime.probe_installed_evidence_lifecycle import (
    _expected_source,
    _reject_external_python_socket,
    _require_resident_routes,
    ordered_activity,
    require_prior_unchanged,
)

_HANDLES = (("synthetic-key", "a" * 64), ("synthetic-key", "b" * 64))


def _seed(db: Path) -> None:
    with closing(sqlite3.connect(db)) as connection:
        connection.executescript(
            """
            create table command_activity (
                activity_id text, occurred_at text, harness text, hook_phase text,
                execution_status text, proof_level text, policy_action text,
                decision_reason_code text, controlling_rule_id text, parse_confidence text,
                uncertainty_class text, match_count integer, prompted integer,
                approval_reuse_status text, receipt_link_status text, receipt_id text,
                evaluation_latency_bucket text, persistence_latency_bucket text, schema_version text
            );
            create table command_activity_correlations (
                activity_id text, kind text, harness text, key_id text, digest text
            );
            create table command_activity_matches (activity_id text, ordinal integer, rule_id text);
            create table command_activity_match_effects (activity_id text, ordinal integer, effect_class text);
            create table command_activity_invocation (activity_id text, invocation_preview text);
            create table command_activity_feedback (activity_id text, label text);
            create table command_activity_shadow_evaluations (activity_id text, comparison text);
            create table runtime_receipts (receipt_id text, policy_decision text);
            create table runtime_receipt_envelopes (receipt_id text, envelope_redacted_json text);
            create table native_hook_decision_receipts (decision_id text, reason_code text);
            insert into command_activity (activity_id, occurred_at, harness, hook_phase, execution_status, proof_level)
            values
                ('first', '2026-01-01T00:00:00.000001+00:00', 'claude-code',
                 'post_success', 'confirmed_success', 'post_hook'),
                ('second', '2026-01-01T00:00:00.000002+00:00', 'claude-code',
                 'post_success', 'confirmed_success', 'post_hook');
            update command_activity set policy_action='allow', decision_reason_code='policy',
                receipt_id='synthetic-receipt', match_count=1 where activity_id='first';
            insert into command_activity_matches values ('first', 0, 'synthetic-rule');
            insert into command_activity_match_effects values ('first', 0, 'workspace_read');
            insert into command_activity_invocation values ('first', 'printf synthetic');
            insert into runtime_receipts values ('synthetic-receipt', 'allow');
            insert into runtime_receipt_envelopes values ('synthetic-receipt', '{}');
            """
        )
        connection.executemany(
            "insert into command_activity_correlations values (?, 'request', 'claude-code', ?, ?)",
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


_THIRD_HANDLE = ("synthetic-key", "c" * 64)


def _add_third(db: Path) -> None:
    with closing(sqlite3.connect(db)) as connection:
        connection.execute(
            """insert into command_activity (activity_id, occurred_at, harness, hook_phase, execution_status, proof_level)
               values ('third', '2026-01-01T00:00:00.000003+00:00', 'claude-code',
                       'post_success', 'confirmed_success', 'post_hook')"""
        )
        connection.execute(
            "insert into command_activity_correlations values ('third', 'request', 'claude-code', ?, ?)",
            _THIRD_HANDLE,
        )
        connection.commit()


def test_prior_rows_and_related_evidence_survive_a_new_generation(tmp_path: Path) -> None:
    db = tmp_path / "guard.db"
    _seed(db)
    first = ordered_activity(db, _HANDLES)
    _add_third(db)
    final = ordered_activity(db, (*_HANDLES, _THIRD_HANDLE))
    require_prior_unchanged(first, final)
    assert final[-1].activity_id == "third"


@pytest.mark.parametrize(
    "mutation",
    [
        "update command_activity set policy_action='block' where activity_id='first'",
        "update command_activity set decision_reason_code='different' where activity_id='first'",
        "update command_activity set receipt_id='different' where activity_id='first'",
        "update command_activity_matches set rule_id='changed' where activity_id='first'",
        "delete from command_activity_match_effects where activity_id='first'",
        "update command_activity_invocation set invocation_preview='changed' where activity_id='first'",
        "insert into command_activity_feedback values ('first', 'changed')",
        "update runtime_receipt_envelopes set envelope_redacted_json='changed' where receipt_id='synthetic-receipt'",
        "insert into command_activity_correlations values ('first', 'session', 'claude-code', 'key', 'extra')",
    ],
)
def test_prior_evidence_rejects_changes_outside_the_ordered_fields(tmp_path: Path, mutation: str) -> None:
    db = tmp_path / "guard.db"
    _seed(db)
    first = ordered_activity(db, _HANDLES)
    _add_third(db)
    with closing(sqlite3.connect(db)) as connection:
        connection.execute(mutation)
        connection.commit()
    final = ordered_activity(db, (*_HANDLES, _THIRD_HANDLE))
    with pytest.raises(RuntimeError, match="prior_evidence_changed"):
        require_prior_unchanged(first, final)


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


def test_route_diagnostics_accept_exact_native_count() -> None:
    _require_resident_routes({"native_resident": 4, "native_fail_safe": 0}, 4)


@pytest.mark.parametrize(
    ("routes", "detail"),
    [
        (None, "inventory=invalid"),
        ({}, "native_resident=missing"),
        ({"native_resident": 2, "native_degraded": 2}, "native_degraded=2"),
        ({"native_resident": 4, "native_fail_safe": True}, "native_fail_safe=invalid"),
        ({"native_resident": 5}, "native_resident=over_expected"),
        ({"native_resident": 3, "synthetic-private-marker": 1}, "unknown_route=present"),
        ({"native_resident": "synthetic-private-marker"}, "native_resident=invalid"),
    ],
)
def test_route_diagnostics_retain_exact_gate_without_payload(routes: object, detail: str) -> None:
    with pytest.raises(RuntimeError, match="non_resident_or_missing_route") as error:
        _require_resident_routes(routes, 4)
    assert detail in str(error.value)
    assert "synthetic-private-marker" not in str(error.value)
