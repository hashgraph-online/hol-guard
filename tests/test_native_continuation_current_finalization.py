"""The continuation writer projects evidence from the rows it commits."""

from __future__ import annotations

import json
import math
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.guard.continuation_runtime import continue_request_after_application
from codex_plugin_scanner.guard.continuation_runtime_local import apply_local_approval_continuation
from codex_plugin_scanner.guard.native_runner_authority import (
    NativeRunnerAuthorityError,
    NativeRunnerAuthorityRefusalError,
    native_runner_authority,
)
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_guard_continuation_runtime import NOW, _live_codex_wait_metadata, _seed_request


@pytest.mark.parametrize("resident", ["current", "older", "unanswered"])
def test_claim_replay_never_splits_the_atomic_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, resident: str
) -> None:
    store = GuardStore(tmp_path / "admission")
    request = _seed_request(store, harness="pi", request_id="admit", metadata={})
    writes: list[str] = []

    def submit(kind: str, args: dict[str, Any], *positional: Any, **keywords: Any) -> dict[str, Any]:
        if kind == "continuation_store_begin":
            writes.append(kind)
            if resident == "older":
                raise NativeRunnerAuthorityRefusalError("native_runner_authority_unknown_kind")
            if resident == "unanswered":
                reply = native_runner_authority(kind, args, *positional, **keywords)
                assert reply["claim_id"].startswith("claim-")
                with sqlite3.connect(store.path) as reader:
                    assert reader.execute(
                        "select claim_id from guard_continuation_claims where request_id='admit' and state='claimed'"
                    ).fetchone() == (reply["claim_id"],)
                raise NativeRunnerAuthorityError("native_runner_authority_timed_out")
            reply = native_runner_authority(kind, args, *positional, **keywords)
            if reply.get("claim_id"):
                assert reply["dispatch"]["result"]["status"] == "blocked_not_resumed"
                assert "worker" not in reply["dispatch"]
            else:
                assert "dispatch" not in reply
            return reply
        elif kind == "continuation_application" and args["op"] == "dispatch":
            pytest.fail("an admitted claim must not need another dispatch lookup")
        elif kind == "continuation_authority" and args["call"] == "store_claim":
            writes.append(args["call"])
        return native_runner_authority(kind, args, *positional, **keywords)

    monkeypatch.setattr("codex_plugin_scanner.guard.native_continuation_authority.native_runner_authority", submit)
    if resident != "current":
        store.resolve_approval_request(
            "admit", resolution_action="block", resolution_scope="artifact", reason="reviewed", resolved_at=NOW
        )
        updated, message = apply_local_approval_continuation(
            store=store,
            updated={"resolved": True},
            request_id="admit",
            action="block",
            harness="pi",
            copy={"body": "Blocked"},
            now=lambda: NOW,
        )
        assert updated["resolved"] is True
        assert "unavailable" in message["body"]
        assert message["title"] == "Decision saved."
        assert writes == ["continuation_store_begin"]
        assert store.get_request_resume("admit") is None
        return

    def unexpected_read(*_args: object, **_kwargs: object) -> None:
        pytest.fail("a current writer must return publication without a second read or projection")

    monkeypatch.setattr(store, "get_request_continuation_replay", unexpected_read)
    monkeypatch.setattr("codex_plugin_scanner.guard.continuation_runtime._payload", unexpected_read)
    first = continue_request_after_application(store, request_row=request, action="block", now=NOW)
    second = continue_request_after_application(store, request_row=request, action="block", now=NOW)
    assert first["continuationEvidenceId"] == second["continuationEvidenceId"]
    assert writes == ["continuation_store_begin"] * 2
    assert len(store.list_events(event_name="review.continuation.attempt")) == 1


@pytest.mark.parametrize("resident", ["current", "older", "unanswered"])
def test_finalization_uses_latest_operation_and_only_retries_a_bound_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, resident: str
) -> None:
    store = GuardStore(tmp_path / "finalize")
    request = _seed_request(store, harness="pi", request_id="req", metadata={})
    writes: list[str] = []

    def submit(kind: str, args: dict[str, Any], *positional: Any, **keywords: Any) -> dict[str, Any]:
        if kind == "continuation_store_finalize":
            writes.append(kind)
            with sqlite3.connect(store.path) as connection:
                connection.execute(
                    "update guard_operations set metadata_json=? where operation_id=?",
                    ('{"late_field":"kept","legacy_score":NaN}', "operation-req"),
                )
            if resident == "older":
                raise NativeRunnerAuthorityRefusalError("native_runner_authority_unknown_kind")
            if resident == "unanswered":
                raise NativeRunnerAuthorityError("native_runner_authority_timed_out")
        elif kind == "continuation_authority" and args["call"] == "store_finalize_projected":
            writes.append(args["call"])
        return native_runner_authority(kind, args, *positional, **keywords)

    monkeypatch.setattr("codex_plugin_scanner.guard.native_continuation_authority.native_runner_authority", submit)
    if resident == "unanswered":
        with pytest.raises(NativeRunnerAuthorityError, match="native_runner_authority_timed_out"):
            continue_request_after_application(store, request_row=request, action="block", now=NOW)
        assert writes == ["continuation_store_finalize"]
        assert store.get_request_resume("req") is None
        return

    result = continue_request_after_application(store, request_row=request, action="block", now=NOW)

    assert result["continuationStatus"] == "blocked_not_resumed"
    expected = ["continuation_store_finalize"]
    if resident == "older":
        expected.append("store_finalize_projected")
    assert writes == expected
    with sqlite3.connect(store.path) as connection:
        row = connection.execute(
            "select metadata_json from guard_operations where operation_id='operation-req'"
        ).fetchone()
    assert row is not None
    metadata = json.loads(row[0])
    assert metadata["late_field"] == "kept"
    assert math.isnan(metadata["legacy_score"])
    assert metadata["continuation"]["evidence_id"] == result["continuationEvidenceId"]
    assert len(store.list_events(event_name="review.continuation.terminal")) == 1


@pytest.mark.parametrize("projection_fails", [False, True])
def test_legacy_owner_notifies_once_before_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, projection_fails: bool
) -> None:
    from codex_plugin_scanner.guard import continuation_runtime

    store = GuardStore(tmp_path / "legacy")
    request = _seed_request(store, harness="pi", request_id="legacy", metadata={})
    notices: list[object] = []
    submit = continuation_runtime.continuation_store_call

    def legacy_writer(store: GuardStore, call: str, **fields: Any) -> dict[str, Any]:
        fields.pop("publish", None)
        return submit(store, call, **fields)

    def unavailable(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("projection unavailable")

    monkeypatch.setattr(continuation_runtime, "continuation_store_call", legacy_writer)
    monkeypatch.setattr(continuation_runtime, "notify_pending_approval_once", notices.append)
    monkeypatch.setattr(store, "get_request_continuation_replay", unavailable)
    with monkeypatch.context() as during_write:
        if projection_fails:
            during_write.setattr(continuation_runtime, "_payload", unavailable)
            with pytest.raises(RuntimeError, match="projection unavailable"):
                continue_request_after_application(store, request_row=request, action="allow", now=NOW)
        else:
            first = continue_request_after_application(store, request_row=request, action="allow", now=NOW)
            assert first["localManualRetryNotification"] is True
    assert len(notices) == 1
    replay = continue_request_after_application(store, request_row=request, action="allow", now=NOW)
    assert "localManualRetryNotification" not in replay
    assert len(notices) == 1


@pytest.mark.parametrize("legacy", [False, True])
def test_waiting_acknowledgment_reconciles_live_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy: bool
) -> None:
    from codex_plugin_scanner.guard import continuation_runtime

    store = GuardStore(tmp_path / "legacy-wait")
    request = _seed_request(store, harness="codex", request_id="live", metadata=_live_codex_wait_metadata())
    submit = continuation_runtime.continuation_store_call
    completed: list[object] = []

    def finishing_writer(store: GuardStore, call: str, **fields: Any) -> dict[str, Any]:
        if legacy:
            fields.pop("publish", None)
        reply = submit(store, call, **fields)
        if call == "store_finalize_current":
            assert reply["finalized"] is True
            assert fields["result"]["status"] == "waiting"
            outcome = store._native_store_call(
                "record_codex_live_completion",
                {"request_id": "live", "action": "allow", "now": "2026-08-24T12:00:01+00:00"},
            )
            assert outcome is not None
            completed.append(outcome["continuationEvidenceId"])
        return reply

    monkeypatch.setattr(continuation_runtime, "continuation_store_call", finishing_writer)
    returned = continue_request_after_application(store, request_row=request, action="allow_once", now=NOW)
    assert returned["continuationStatus"] == "resumed"
    assert completed == [returned["continuationEvidenceId"]]
