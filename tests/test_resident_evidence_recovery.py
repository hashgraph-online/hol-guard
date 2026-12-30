"""The resident client for the hook evidence writer: wire shape and the two signals it consumes."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.guard import resident_evidence_client, sqlite_recovery
from codex_plugin_scanner.guard.resident_evidence_client import (
    ResidentEvidenceClient,
)

# pyright: reportAny=false, reportPrivateUsage=false, reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false
from tests.test_resident_evidence_client import (
    _FATAL,
    _answer,
    _install,
    _resident_holding_a_fatal_store,
)
from tests.test_resident_evidence_client import writer as writer


def test_reading_counters_strips_the_resident_signals(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _answer({"running": True, "policy_mutations": 2, "store_fatal": None}))

    stats = writer.stats()

    # The signals are not counters.
    assert "policy_mutations" not in stats
    assert "store_fatal" not in stats
    assert stats["running"] is True


def test_a_reported_fatal_store_runs_the_store_recovery_once(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    respond = _resident_holding_a_fatal_store({"running": True, "policy_mutations": 0})
    _install(monkeypatch, respond)

    writer.stats()

    recovered = writer._store.recovered
    assert len(recovered) == 1
    error = recovered[0]
    assert isinstance(error, sqlite3.DatabaseError)
    assert getattr(error, "sqlite_errorcode", None) == 11
    # The resident keeps the failure until this client names it, and the next
    # request is what names it.
    assert respond.sent[0]["store_fatal_ack"] is None
    writer.stats()
    assert respond.sent[1]["store_fatal_ack"] == _FATAL["id"]
    # One failure, one recovery: the acknowledgement ends it on both sides.
    assert len(writer._store.recovered) == 1
    writer.stats()
    assert respond.sent[2]["store_fatal_ack"] is None
    assert len(writer._store.recovered) == 1


def test_a_terminal_notice_keeps_its_key_and_waits_for_native_proof(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    fatal = {**_FATAL, "store_key": "failed-file"}
    stopped = _answer({"drained": True, "store_fatal": fatal})
    _install(monkeypatch, stopped)
    answers = iter((None, {"status": "reinitialized"}))

    def recover(home: Path, code: str, key: str, *, accept_healthy: bool) -> tuple[bool, object]:
        assert (home, code, key, accept_healthy) == (writer.guard_home, _FATAL["code"], "failed-file", True)
        return True, next(answers)

    monkeypatch.setattr(sqlite_recovery, "recover_sqlite_evidence_notice", recover)
    monkeypatch.setattr(
        writer._store, "_apply_native_sqlite_recovery", lambda answer, **_: answer is not None, raising=False
    )
    assert writer.stop()
    assert writer._fatal_ack is None
    assert writer._store.recovered == []

    running = _answer({"running": True})
    _install(monkeypatch, running)
    writer.stats()
    assert running.sent[0]["store_fatal_ack"] is None
    assert writer._fatal_ack == _FATAL["id"]
    assert writer._store.recovered == []


@pytest.mark.parametrize("raises", [False, True])
def test_drain_store_recovery_retries_locally_until_it_can_return_an_ack(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, raises: bool
) -> None:
    recovered: list[BaseException] = []

    def recover(error: BaseException, *, accept_healthy: bool) -> bool:
        assert accept_healthy
        recovered.append(error)
        if len(recovered) == 1:
            if raises:
                raise RuntimeError("rebuild is busy")
            return False
        return True

    def unexpected_transport(**_kwargs: object) -> None:
        pytest.fail("the direct-drain recovery must not request a resident")

    monkeypatch.setattr(writer._store, "_recover_fatal_sqlite_store", recover)
    _install(monkeypatch, unexpected_transport)
    assert writer.recover_drain_store_fatal(_FATAL) is None
    assert writer.recover_drain_store_fatal(_FATAL) == "fatal-1"
    assert writer._fatal_ack is None
    assert len(recovered) == 2
    assert all(isinstance(error, sqlite3.DatabaseError) for error in recovered)


def test_late_writer_reply_cannot_clear_an_ack_it_did_not_send(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    delayed = _answer({"running": True})
    newer = _answer({"running": True, "store_fatal": _FATAL})

    def interleave(**kwargs: Any) -> dict[str, Any]:
        reply = delayed(**kwargs)
        _install(monkeypatch, newer)
        writer.stats()
        return reply

    _install(monkeypatch, interleave)
    writer.stats()
    assert delayed.sent[0]["store_fatal_ack"] is None
    _install(monkeypatch, delayed)
    writer.stats()
    assert delayed.sent[1]["store_fatal_ack"] == _FATAL["id"]
    assert len(writer._store.recovered) == 1


@pytest.mark.parametrize("delegated", [True, False])
def test_recovery_result_is_discarded_after_a_new_owner_or_notice(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, delegated: bool
) -> None:
    replacement = {**_FATAL, "id": "replacement"}
    if delegated:
        replacement.update(id=_FATAL["id"], store_key="store", recovery_owner="resident")
    repairs = []

    def recover(*_args: object, **_kwargs: object) -> bool:
        repairs.append(True)
        if len(repairs) == 1:
            _install(monkeypatch, _answer({"running": True, "store_fatal": replacement}))
            writer.stats()
        return True

    monkeypatch.setattr(resident_evidence_client, "apply_sqlite_evidence_recovery", recover)
    _install(monkeypatch, _answer({"running": True, "store_fatal": _FATAL}))
    writer.stats()
    assert repairs == [True]
    later = _answer({"running": True})
    _install(monkeypatch, later)
    writer.stats()
    writer.stats()
    assert later.sent[0]["store_fatal_ack"] is None
    assert later.sent[1]["store_fatal_ack"] == (None if delegated else "replacement")
    assert len(repairs) == (1 if delegated else 2)


def test_a_live_resident_owns_its_keyed_recovery(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    notice = {**_FATAL, "store_key": "fixture", "recovery_owner": "resident"}
    respond = _answer({"running": True, "store_fatal": notice})
    _install(monkeypatch, respond)

    writer.stats()
    writer.stats()

    assert writer._store.recovered == []
    assert all(request["store_fatal_ack"] is None for request in respond.sent)


def test_an_ordinary_counter_read_never_recovers_the_store(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _answer({"running": True, "policy_mutations": 0, "store_fatal": None}))

    writer.stats()

    assert writer._store.recovered == []


def test_stopping_sends_its_own_drain_budget_rather_than_either_default(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    respond = _answer({"drained": True, "policy_mutations": 1, "store_fatal": None})
    _install(monkeypatch, respond)

    assert writer.stop(timeout_seconds=0.5) is True
    assert respond.sent[0]["timeout_seconds"] == 0.5


@pytest.mark.parametrize("raises", [False, True])
def test_a_recovery_that_fails_is_retried_rather_than_acknowledged(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, raises: bool
) -> None:
    attempts: list[BaseException] = []

    def recover(error: BaseException, *, accept_healthy: bool) -> bool:
        assert accept_healthy
        attempts.append(error)
        if len(attempts) == 1:
            if raises:
                raise OSError("quarantine failed")
            return False
        return True

    monkeypatch.setattr(writer._store, "_recover_fatal_sqlite_store", recover)
    respond = _resident_holding_a_fatal_store({"running": True, "policy_mutations": 0})
    _install(monkeypatch, respond)

    # The failed recovery is not an error the caller sees, and it is not an
    # acknowledgement either: the resident still holds the failure.
    writer.stats()
    assert len(attempts) == 1
    assert respond.sent[0]["store_fatal_ack"] is None

    writer.stats()
    assert len(attempts) == 2
    assert respond.sent[1]["store_fatal_ack"] is None

    writer.stats()
    assert len(attempts) == 2
    assert respond.sent[2]["store_fatal_ack"] == _FATAL["id"]


def test_a_failure_reported_on_a_submission_recovers_without_a_counter_read(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _resident_holding_a_fatal_store({"queued": True, "policy_mutations": 3}))

    assert (
        writer.submit_hook_edge_evidence(
            receipt={"decision_id": "d-1"}, receipt_recorded=False, activity=None, activity_recorded=False
        )
        is True
    )

    assert len(writer._store.recovered) == 1


def test_a_drain_result_survives_a_recovery_that_raises(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def recover(_error: BaseException, **_kwargs: Any) -> bool:
        raise OSError("quarantine failed")

    monkeypatch.setattr(writer._store, "_recover_fatal_sqlite_store", recover)
    _install(monkeypatch, _answer({"drained": True, "policy_mutations": 0, "store_fatal": _FATAL}))

    # The writer has already left the resident's registry, so losing the drain
    # result to a recovery failure would lose it for good.
    assert writer.stop(timeout_seconds=0.5) is True
