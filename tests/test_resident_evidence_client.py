"""The resident client for the hook evidence writer: wire shape and the two signals it consumes."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import resident_evidence_client, sqlite_recovery
from codex_plugin_scanner.guard.resident_evidence_client import (
    ResidentEvidenceClient,
    ResidentEvidenceUnavailableError,
)

# pyright: reportAny=false, reportPrivateUsage=false, reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false


# The signal shape the resident reports: a failure plus the identifier that
# clears it once this client has recovered from it.
_FATAL: dict[str, Any] = {"id": "fatal-1", "code": "native_guard_store_sqlite_corrupt"}


class _Identity:
    sha256 = "b" * 64


class _Status:
    identity = _Identity()
    capabilities: SimpleNamespace | None = None


class _Store:
    """The parts of ``GuardStore`` the client holds: a home, a source, recovery."""

    def __init__(self, guard_home: Path) -> None:
        self.guard_home = guard_home
        self.guard_source = "oauth"
        self.recovered: list[BaseException] = []

    def _recover_fatal_sqlite_store(self, error: BaseException, **_kwargs: Any) -> bool:
        self.recovered.append(error)
        return True


def _answer(payload: dict[str, Any], *, status: str = "ok", code: str = "ok") -> Any:
    """A resident reply bound to whatever request the client just sent."""

    sent: list[dict[str, Any]] = []

    def respond(*, request: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
        sent.append(request)
        digest = "sha256:" + resident_evidence_client._canonical_request_sha256(request)
        return {
            "schema": "guard-hook-evidence-writer-result.v1",
            "request_id": request["request_id"],
            "request_sha256": digest,
            "status": status,
            # A fresh copy each call: the client consumes the signals out of
            # the payload it is handed, and a shared dict would hide a second
            # report behind the first read.
            "code": code,
            "payload": dict(payload),
        }

    respond.sent = sent  # pyright: ignore[reportFunctionMemberAccess]
    return respond


def _resident_holding_a_fatal_store(payload: dict[str, Any]) -> Any:
    """A resident that keeps reporting its failure until the client names it.

    The acknowledgement a request carries is applied before the reply is
    built, so a failure recorded after it is still reported.
    """

    sent: list[dict[str, Any]] = []
    pending: list[dict[str, Any] | None] = [_FATAL]

    def respond(*, request: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
        sent.append(request)
        if request.get("store_fatal_ack") == _FATAL["id"]:
            pending[0] = None
        body = dict(payload)
        body["store_fatal"] = pending[0]
        return {
            "schema": "guard-hook-evidence-writer-result.v1",
            "request_id": request["request_id"],
            "request_sha256": "sha256:" + resident_evidence_client._canonical_request_sha256(request),
            "status": "ok",
            "code": "ok",
            "payload": body,
        }

    respond.sent = sent  # pyright: ignore[reportFunctionMemberAccess]
    return respond


@pytest.fixture
def writer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ResidentEvidenceClient:
    monkeypatch.setattr(resident_evidence_client, "ensure_resident_prerequisite", lambda _home: True)
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: _Status())
    monkeypatch.setattr(resident_evidence_client, "native_record_resident_success", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(resident_evidence_client, "native_record_resident_failure", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(sqlite_recovery, "recover_sqlite_evidence_notice", lambda *_args, **_kwargs: (False, None))
    return ResidentEvidenceClient(store=_Store(tmp_path / "guard-home"))


def _install(monkeypatch: pytest.MonkeyPatch, respond: Any) -> None:
    monkeypatch.setattr(resident_evidence_client, "_resident_request", respond)


def test_a_command_activity_submission_sends_the_flat_writer_request(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    respond = _answer({"queued": True})
    _install(monkeypatch, respond)

    queued = writer._queued(
        {
            "action": "submit_command_activity",
            "harness": "claude-code",
            "event": "PreToolUse",
            "payload": {"tool_name": "Bash"},
            "succeeded": True,
            "policy_action": "allow",
            "approval_reuse_status": "not-applicable",
            "receipt_id": None,
            "prompted": False,
        }
    )

    assert queued is True
    request = respond.sent[0]
    assert request["schema"] == "guard-hook-evidence-writer-request.v1"
    assert request["action"] == "submit_command_activity"
    assert request["guard_home"] == str(writer.guard_home)
    assert request["harness"] == "claude-code"
    assert request["payload"] == {"tool_name": "Bash"}
    assert request["approval_reuse_status"] == "not-applicable"
    # Always on the wire: the resident digests the request it decoded, and a
    # key sent only sometimes would make the two digests disagree.
    assert request["store_fatal_ack"] is None
    # The action fields are flat beside the envelope, not nested under a query.
    assert "query" not in request


def test_a_reply_bound_to_another_request_is_never_read_as_queued(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def respond(*, request: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
        return {
            "request_id": request["request_id"],
            "request_sha256": "sha256:" + "0" * 64,
            "status": "ok",
            "code": "ok",
            "payload": {"queued": True},
        }

    _install(monkeypatch, respond)

    with pytest.raises(ResidentEvidenceUnavailableError):
        writer.submit_hook_edge_evidence(
            receipt={"receipt": "shaped"}, receipt_recorded=False, activity=None, activity_recorded=False
        )


@pytest.mark.parametrize("feature", ["hook-evidence-post-tool-v1", "post-tool-evidence-ack-v1"])
def test_post_tool_submission_leaves_result_interpretation_to_the_resident(
    feature: str, writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    answer = _answer({"queued": True})

    def respond(*, required_feature: str, **kwargs: Any) -> dict[str, Any]:
        assert required_feature == feature
        return answer(**kwargs)

    _install(monkeypatch, respond)
    monkeypatch.setattr(_Status, "capabilities", SimpleNamespace(features=(feature, "hook-evidence-post-tool-v1")))
    payload = {"tool_name": "Bash", "exit_code": 3}
    assert writer.submit_post_tool_activity(harness="claude-code", event="PostToolUseFailure", payload=payload)
    (request,) = answer.sent
    assert request["action"] == "submit_post_tool_activity"
    assert request["event"] == "PostToolUseFailure"
    assert request["payload"] == payload
    assert "succeeded" not in request


def test_pre_tool_submission_leaves_response_interpretation_to_the_resident(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = _Status()
    status.capabilities = SimpleNamespace(features=("hook-evidence-pre-tool-v1",))
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: status)
    answer = _answer({"queued": True})

    def respond(*, required_feature: str, **kwargs: Any) -> dict[str, Any]:
        assert required_feature == "hook-evidence-pre-tool-v1"
        return answer(**kwargs)

    _install(monkeypatch, respond)
    assert writer.submit_hook_edge_evidence(
        receipt=None,
        receipt_recorded=False,
        activity={
            "harness": "claude-code",
            "payload": {"tool_name": "Bash"},
            "response": {"policy_action": "block", "prompted": True, "reason": "Review unavailable"},
            "settled": False,
        },
        activity_recorded=False,
    )
    (request,) = answer.sent
    assert request["action"] == "submit_pre_tool_activity"
    assert request["response"] == {"policy_action": "block", "prompted": True}
    assert request["settled"] is False
    assert "succeeded" not in request


def test_final_pre_tool_submission_binds_receipt_before_activity(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = _Status()
    status.capabilities = SimpleNamespace(features=("hook-evidence-final-pre-tool-v1",))
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: status)
    answer = _answer({"queued": True, "receipt_queued": True})

    def respond(*, required_feature: str, **kwargs: Any) -> dict[str, Any]:
        assert required_feature == "hook-evidence-final-pre-tool-v1"
        return answer(**kwargs)

    _install(monkeypatch, respond)
    receipt = {"decision_id": "decision-1", "schema": "guard-native-hook-decision-receipt.v1"}
    assert writer.submit_hook_edge_evidence(
        receipt=receipt,
        receipt_recorded=False,
        activity={
            "harness": "codex",
            "payload": {"tool_name": "Bash"},
            "response": {"policy_action": "warn", "prompted": False, "reason": "Review unavailable"},
            "settled": True,
        },
        activity_recorded=False,
    )
    (request,) = answer.sent
    assert request["action"] == "submit_final_pre_tool_activity"
    assert request["receipt"] == receipt
    assert request["receipt_id"] == "decision-1"
    assert request["settled"] is True


def test_edge_submission_falls_back_only_for_missing_writer_features(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, object]] = []

    def queued(action: dict[str, object], *, required_feature: str = "hook-evidence-writer-v1") -> bool:
        calls.append((required_feature, action["action"]))
        if required_feature == "hook-edge-evidence-v1":
            error = ResidentEvidenceUnavailableError()
            error.reason = "resident_evidence_client_hook_edge_evidence_feature_missing"
            raise error
        if required_feature == "hook-evidence-final-pre-tool-v1":
            error = ResidentEvidenceUnavailableError()
            error.reason = "resident_evidence_client_final_pre_tool_feature_missing"
            raise error
        return True

    monkeypatch.setattr(writer, "_queued", queued)
    assert writer.submit_hook_edge_evidence(
        receipt={"decision_id": "decision-1"},
        receipt_recorded=False,
        activity={
            "harness": "codex",
            "payload": {"tool_name": "Bash"},
            "response": {"policy_action": "warn"},
            "settled": True,
        },
        activity_recorded=False,
    )
    assert calls == [
        ("hook-edge-evidence-v1", "submit_hook_edge_evidence"),
        ("hook-evidence-final-pre-tool-v1", "submit_final_pre_tool_activity"),
        ("hook-evidence-writer-v1", "submit_native_decision_receipt"),
        ("hook-evidence-pre-tool-v1", "submit_pre_tool_activity"),
    ]


def test_edge_submission_does_not_replay_a_non_feature_failure(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = _Status()
    status.capabilities = SimpleNamespace(features=("hook-evidence-writer-v1", "hook-edge-evidence-v1"))
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: status)
    sent: list[str] = []

    def respond(*, required_feature: str, **_kwargs: object) -> None:
        sent.append(required_feature)
        assert required_feature == "hook-edge-evidence-v1"
        # A runtime change observed after send cannot justify a retry.
        status.capabilities = SimpleNamespace(features=("hook-evidence-writer-v1",))

    _install(monkeypatch, respond)
    with pytest.raises(ResidentEvidenceUnavailableError) as caught:
        writer.submit_hook_edge_evidence(
            receipt={"decision_id": "decision-1"},
            receipt_recorded=False,
            activity=None,
            activity_recorded=False,
        )
    assert caught.value.reason == "resident_evidence_client_unavailable"
    assert sent == ["hook-edge-evidence-v1"]


def test_post_tool_submission_reports_a_missing_runtime_feature(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = _Status()
    status.capabilities = SimpleNamespace(features=("hook-evidence-writer-v1",))
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: status)
    _install(monkeypatch, lambda **_kwargs: None)

    with pytest.raises(ResidentEvidenceUnavailableError, match="post_tool_feature_missing"):
        writer.submit_post_tool_activity(harness="pi", event="PostToolUse", payload={})


def test_a_resident_error_raises_the_store_exception_its_code_names(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(
        monkeypatch,
        _answer({"message": "bad evidence"}, status="error", code="native_guard_store_value_error"),
    )

    with pytest.raises(ValueError, match="bad evidence"):
        writer._queued(
            {
                "action": "submit_composio_discovery",
                "harness": "claude-code",
                "payload": {"tool_name": "mcp__composio__composio_search_tools"},
                "succeeded": True,
            }
        )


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


def test_a_writer_refusal_raises_the_writer_error_not_a_store_failure(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _answer({"message": "no writer"}, status="error", code="writer_unavailable"))

    with pytest.raises(ResidentEvidenceUnavailableError) as raised:
        writer.submit_hook_edge_evidence(
            receipt={"decision_id": "d-1"}, receipt_recorded=False, activity=None, activity_recorded=False
        )

    assert raised.value.reason == "resident_evidence_client_writer_unavailable"


def test_a_start_builds_the_writer_before_any_hook_submits(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    respond = _answer({"running": True, "policy_mutations": 0, "store_fatal": None})
    _install(monkeypatch, respond)

    assert writer.start() is True

    # Building the writer is what replays its journal. The daemon asks for it
    # at startup so the first hook to record a decision does not wait for it.
    assert respond.sent[0]["action"] == "start"


def test_a_start_the_resident_refuses_is_reported_rather_than_raised(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _answer({"message": "no writer"}, status="error", code="writer_unavailable"))

    # Warming the writer is not the daemon's to fail on. A resident that
    # refuses here refuses the submission too, and that is where the caller
    # that is recording something learns it.
    assert writer.start() is False


def test_a_start_recovers_a_store_failure_the_resident_is_holding(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _resident_holding_a_fatal_store({"running": True, "policy_mutations": 1}))

    assert writer.start() is True

    # The reply carries the signals every reply carries, so the warm-up reads
    # them rather than leaving the failure for whatever calls next.
    assert len(writer._store.recovered) == 1


def test_an_unreachable_resident_reads_as_a_writer_that_stopped_running() -> None:
    stats = resident_evidence_client.unreachable_writer_stats()

    # A health reader treats a started writer that is not running as a fault.
    # A resident nobody can reach is that fault, not a reason to refuse the
    # whole health report.
    assert stats["started"] is True
    assert stats["running"] is False
    assert stats["degraded"] is True
    assert "store_fatal" not in stats and "policy_mutations" not in stats
    stats["degraded"] = False
    assert resident_evidence_client.unreachable_writer_stats()["degraded"] is True


def test_a_contained_failure_sends_the_native_sink_shape(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    respond = _answer({"queued": True})
    _install(monkeypatch, respond)

    queued = writer.submit_contained_failure(harness="omp", kind="pytest-v1", reason_code="synthetic", exit_code=126)

    assert queued is True
    request = respond.sent[0]
    assert request["action"] == "submit_contained_failure"
    # The resident refuses unknown fields, and an absent payload is left out.
    assert {key: request[key] for key in ("harness", "kind", "reason_code", "exit_code")} == {
        "harness": "omp",
        "kind": "pytest-v1",
        "reason_code": "synthetic",
        "exit_code": 126,
    }
    assert "payload" not in request


def test_a_contained_failure_record_waits_at_most_half_a_second(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    budgets: list[float] = []
    respond = _answer({"queued": True})

    def timed(**kwargs: Any) -> dict[str, Any]:
        budgets.append(kwargs["timeout_seconds"])
        return respond(**kwargs)

    _install(monkeypatch, timed)

    writer.submit_contained_failure(harness="omp", kind="pytest-v1", reason_code="synthetic", exit_code=126)
    writer.submit_hook_edge_evidence(
        receipt={"decision_id": "ordinary"}, receipt_recorded=False, activity=None, activity_recorded=False
    )

    # The run already failed; recording it must not hold that failure up,
    # while every other submission keeps its ordinary budget.
    assert budgets == [0.5, 5.0]


def test_a_contained_failure_record_leaves_the_store_failure_to_the_long_lived_client(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    respond = _resident_holding_a_fatal_store({"queued": True})
    _install(monkeypatch, respond)

    assert writer.submit_contained_failure(harness="omp", kind="pytest-v1", reason_code="synthetic", exit_code=126)

    # The recording client is one-shot: it could never send the acknowledgement
    # a recovery owes, so it must not start one. The resident keeps reporting
    # the failure for the daemon's own client to recover and acknowledge.
    assert writer._store.recovered == []
    assert writer._pending_fatal is None
    writer.stats()
    assert len(writer._store.recovered) == 1
    writer.stats()
    assert respond.sent[2]["store_fatal_ack"] == _FATAL["id"]
