"""Transport, paging, oversize and unavailable-status behavior of the native Review outbox store."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_guard_store, native_runtime_resilience, store_review_event_outbox
from codex_plugin_scanner.guard.cli.connect_flow import build_connect_status_payload
from codex_plugin_scanner.guard.cloud_control.cloud_review_settings import cloud_review_settings_status
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable
from codex_plugin_scanner.guard.store import GuardStore
from tests.native_store_shims import refresh_review_event_outbox_binding

# pyright: reportAny=false, reportPrivateUsage=false, reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false, reportUnknownLambdaType=false


_IDENTITY: dict[str, Any] = {
    "oauth_subject_hash": "a" * 64,
    "workspace_id": "workspace-1",
    "machine_id": "machine-1",
    "machine_installation_id": "install-1",
}


def _unavailable_native(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(**_kwargs: Any) -> tuple[Any, int | None]:
        raise native_guard_store._unavailable("native_guard_store_prerequisite_unavailable")

    monkeypatch.setattr(store_review_event_outbox, "native_guard_store_call", refuse)


def test_connect_status_reports_unavailable_outbox_instead_of_falling_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _unavailable_native(monkeypatch)
    monkeypatch.setattr(store, "get_effective_guard_connect_state", lambda *, now: None)
    payload = build_connect_status_payload(
        store=store,
        sync_url="https://hol.org/api/guard/receipts/sync",
        connect_url="https://hol.org/guard/connect",
    )
    outbox = payload["review_event_outbox"]
    assert isinstance(outbox, dict)
    assert outbox["outbox_available"] is False
    assert outbox["unavailable_reason"] == "native_guard_store_prerequisite_unavailable"
    assert payload["sync_summary"] == {
        "available": False,
        "unavailable_reason": "native_guard_store_prerequisite_unavailable",
    }


def test_connect_status_does_not_guess_a_first_sync_it_cannot_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _unavailable_native(monkeypatch)
    monkeypatch.setattr(store, "get_effective_guard_connect_state", lambda *, now: None)
    monkeypatch.setattr(
        store,
        "get_cloud_sync_profile",
        lambda: {"sync_url": "https://hol.org/api/guard/receipts/sync"},
    )
    monkeypatch.setattr(store, "get_oauth_local_credential_health", lambda: {"configured": True, "state": "healthy"})
    payload = build_connect_status_payload(
        store=store,
        sync_url="https://hol.org/api/guard/receipts/sync",
        connect_url="https://hol.org/guard/connect",
    )
    assert payload["milestone"] == "sync_status_unavailable"
    assert payload["sync_summary"]["available"] is False  # type: ignore[index]


def test_cloud_review_settings_status_flags_unavailable_outbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _unavailable_native(monkeypatch)
    status = cloud_review_settings_status(store)
    assert status["outbox_available"] is False
    assert status["outbox_unavailable_reason"] == "native_guard_store_prerequisite_unavailable"
    assert status["pending_uploads"] == 0


def test_unavailable_error_is_never_swallowed_by_non_status_callers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _unavailable_native(monkeypatch)
    with pytest.raises(NativeGuardStoreUnavailable):
        refresh_review_event_outbox_binding(store)


def test_invalid_reason_from_the_resident_is_surfaced() -> None:
    with pytest.raises(NativeGuardStoreUnavailable) as raised:
        native_guard_store._raise_for_code(
            "native_guard_store_invalid", {"message": "native_guard_store_unknown_method"}
        )
    assert raised.value.reason == "native_guard_store_unknown_method"
    with pytest.raises(NativeGuardStoreUnavailable) as raised:
        native_guard_store._raise_for_code("native_guard_store_invalid", {"message": "free text, not a code"})
    assert raised.value.reason == "native_guard_store_invalid"


def _patch_transport(
    monkeypatch: pytest.MonkeyPatch, clock: list[float], seen: dict[str, Any], on_request: Callable[[], None]
) -> None:
    monkeypatch.setattr(native_guard_store, "ensure_resident_prerequisite", lambda _home, **_kwargs: True)
    monkeypatch.setattr(native_guard_store.time, "monotonic", lambda: clock[0])

    def request(**kwargs: Any) -> None:
        seen.update(kwargs)
        on_request()
        return None

    monkeypatch.setattr(native_guard_store, "_resident_request", request)


def _call(tmp_path: Path, deadline: float) -> None:
    native_guard_store.native_guard_store_call(
        store_path=tmp_path / "guard.db",
        guard_home=tmp_path,
        source="default",
        method="get_review_event_oauth_binding",
        args={},
        deadline_monotonic=deadline,
    )


def test_transport_wait_is_capped_at_the_callers_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [100.0]
    seen: dict[str, Any] = {}
    _patch_transport(monkeypatch, clock, seen, lambda: None)
    with pytest.raises(NativeGuardStoreUnavailable):
        _call(tmp_path, deadline=103.0)
    assert seen["timeout_seconds"] == pytest.approx(3.0)
    assert seen["request"]["busy_timeout_ms"] == 3000


def test_transport_does_not_start_after_the_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [105.0]
    seen: dict[str, Any] = {}
    _patch_transport(monkeypatch, clock, seen, lambda: None)
    with pytest.raises(TimeoutError):
        _call(tmp_path, deadline=105.0)
    assert seen == {}


def test_transport_uses_budget_left_after_the_gate_wait(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [100.0]
    seen: dict[str, Any] = {}
    _patch_transport(monkeypatch, clock, seen, lambda: None)
    clock[0] = 108.0  # the storage gate consumed most of a 10 s budget
    with pytest.raises(NativeGuardStoreUnavailable):
        _call(tmp_path, deadline=110.0)
    assert seen["timeout_seconds"] == pytest.approx(2.0)
    assert seen["request"]["busy_timeout_ms"] == 2000


def test_store_records_native_call_timing_in_the_sqlite_profiler(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    monkeypatch.setattr(store_review_event_outbox, "native_guard_store_call", lambda **_kwargs: (None, None))
    _ = store.get_review_event_oauth_binding()
    assert store._sqlite_profiler().snapshot()["transactions"] >= 1


def test_busy_native_call_counts_as_busy_locked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home")

    def busy(**_kwargs: Any) -> tuple[Any, int | None]:
        native_guard_store._raise_for_code("native_guard_store_busy", None)
        raise AssertionError("unreachable")

    monkeypatch.setattr(store_review_event_outbox, "native_guard_store_call", busy)
    with pytest.raises(sqlite3.OperationalError):
        store.get_review_event_oauth_binding()
    assert store._sqlite_profiler().snapshot()["busy_locked"] >= 1


def test_snapshot_history_follows_the_resident_cursor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home")
    pages = [
        {"snapshots": [{"n": 1}, {"n": 2}], "next": {"request_sequence": 5, "stream_sequence": 2}},
        {"snapshots": [{"n": 3}], "next": None},
    ]
    sent: list[dict[str, Any]] = []

    def call(**kwargs: Any) -> tuple[Any, None]:
        sent.append(dict(kwargs["args"]))
        return pages[len(sent) - 1], None

    monkeypatch.setattr(store_review_event_outbox, "native_guard_store_call", call)
    assert store.list_review_event_snapshots("request-1") == [{"n": 1}, {"n": 2}, {"n": 3}]
    assert sent == [
        {"request_id": "request-1"},
        {"request_id": "request-1", "after": {"request_sequence": 5, "stream_sequence": 2}},
    ]


def test_snapshot_paging_without_progress_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home")
    cursor = {"request_sequence": 5, "stream_sequence": 2}
    monkeypatch.setattr(
        store_review_event_outbox,
        "native_guard_store_call",
        lambda **_kwargs: ({"snapshots": [{"n": 1}], "next": cursor}, None),
    )
    with pytest.raises(ValueError, match="no progress"):
        _ = store.list_review_event_snapshots("request-1")


def test_oversized_ready_event_is_quarantined_then_the_batch_is_requeried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    identity = _IDENTITY
    replies: list[list[dict[str, object]]] = [
        [{"sequence": 7, "payload_json": "", "payload_oversized": True, "payload_bytes": 3_000_000, **identity}],
        [{"sequence": 8, "payload_json": "{}", **identity}],
    ]
    monkeypatch.setattr(store_review_event_outbox, "native_guard_store_call", lambda **_kwargs: (replies.pop(0), None))
    quarantined: list[tuple[int, dict[str, Any]]] = []

    def quarantine(sequence: int, **kwargs: Any) -> int:
        quarantined.append((sequence, kwargs))
        return 1

    monkeypatch.setattr(store, "quarantine_review_event", quarantine)
    events = store.list_ready_review_events(now="2026-09-01T12:00:00+00:00", limit=10, **identity)
    assert [event["sequence"] for event in events] == [8]
    assert quarantined[0][0] == 7
    assert quarantined[0][1]["reason"] == "event_exceeds_upload_limit"


def test_unquarantinable_oversized_event_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home")
    identity = _IDENTITY
    reply = [{"sequence": 7, "payload_json": "", "payload_oversized": True, "payload_bytes": 9, **identity}]
    monkeypatch.setattr(store_review_event_outbox, "native_guard_store_call", lambda **_kwargs: (reply, None))
    monkeypatch.setattr(store, "quarantine_review_event", lambda *_a, **_k: 0)
    with pytest.raises(ValueError, match="could not be quarantined"):
        _ = store.list_ready_review_events(now="2026-09-01T12:00:00+00:00", limit=10, **identity)


def test_the_request_digest_never_covers_the_policy_integrity_key() -> None:
    """The resident drops the same argument names before it digests the request.

    The client checks ``request_sha256`` on every reply, so if the two lists
    disagree every signed policy write fails as a digest mismatch.
    """

    request: dict[str, Any] = {
        "schema": "guard-store-request.v1",
        "request_id": "digest",
        "store_path": "/guard-home/guard.db",
        "guard_home": "/guard-home",
        "method": "upsert_policy",
        "source": "guard",
        "busy_timeout_ms": 5000,
        "args": {"harness": "codex", "scope": "artifact", "integrity_key_id": "key-1"},
    }
    bare = native_guard_store._canonical_request_sha256(native_guard_store._digest_material(request))

    keyed = {**request, "args": {**request["args"], "integrity_key_b64": "c2VjcmV0"}}
    other_key = {**request, "args": {**request["args"], "integrity_key_b64": "ZGlmZmVyZW50"}}
    assert native_guard_store._canonical_request_sha256(native_guard_store._digest_material(keyed)) == bare
    assert native_guard_store._canonical_request_sha256(native_guard_store._digest_material(other_key)) == bare

    renamed = {**request, "args": {**request["args"], "integrity_key_id": "key-2"}}
    assert native_guard_store._canonical_request_sha256(native_guard_store._digest_material(renamed)) != bare
    assert "integrity_key_b64" not in native_guard_store._digest_material(keyed)["args"]
    assert keyed["args"]["integrity_key_b64"] == "c2VjcmV0"

    wrapped = {
        **request,
        "method": "hook_review_pause_effect",
        "args": {
            "action": "saved_decision",
            "method": "record_native_review_admission",
            "args": {"integrity_key_id": "key-1", "integrity_key_b64": "c2VjcmV0"},
        },
    }
    wrapped_other_key = {
        **wrapped,
        "args": {
            **wrapped["args"],
            "args": {"integrity_key_id": "key-1", "integrity_key_b64": "ZGlmZmVyZW50"},
        },
    }
    wrapped_material = native_guard_store._digest_material(wrapped)
    wrapped_digest = native_guard_store._canonical_request_sha256(wrapped_material)
    other_wrapped_digest = native_guard_store._canonical_request_sha256(
        native_guard_store._digest_material(wrapped_other_key)
    )
    assert wrapped_digest == other_wrapped_digest
    assert "integrity_key_b64" not in wrapped_material["args"]["args"]
    assert wrapped["args"]["args"]["integrity_key_b64"] == "c2VjcmV0"


def test_a_store_call_resolves_the_runtime_status_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    resolved: list[object] = []

    class _Status:
        identity = None

    status = _Status()
    _patch_transport(monkeypatch, [100.0], seen, lambda: None)
    monkeypatch.setattr(native_guard_store, "native_runtime_status", lambda: resolved.append(status) or status)

    with pytest.raises(NativeGuardStoreUnavailable):
        _call(tmp_path, 130.0)

    assert resolved == [status]
    assert seen["status"] is status


@pytest.mark.parametrize(
    "malformed",
    [
        "payload",
        "envelope",
        "success-generation",
        "error-null-code",
        "error-ok-code",
        "error-unknown-code",
        "error-payload",
        "error-message",
        "error-generation",
        "error-extra",
        "error-missing-field",
    ],
)
def test_cloud_cli_status_only_records_health_after_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, malformed: str
) -> None:
    identity = "a" * 64
    now = "2026-01-01T00:00:00Z"
    payload = {
        "generated_at": now,
        "last_sync_at": None,
        "fleet_posture": {
            "reporting": "minimal",
            "managed": False,
            "opt_out_ignored": False,
            "full_inventory_requested": False,
            "last_sent": None,
        },
    }
    runtime_status = SimpleNamespace(
        identity=SimpleNamespace(sha256=identity),
        capabilities=SimpleNamespace(
            features={native_guard_store.GUARD_STORE_FEATURE, native_guard_store.CLOUD_CLI_STATUS_FEATURE}
        ),
    )
    monkeypatch.setattr(native_guard_store, "native_runtime_status", lambda: runtime_status)
    monkeypatch.setattr(native_guard_store, "ensure_resident_prerequisite", lambda *_args, **_kwargs: True)

    bad = True
    application_error = False

    def request(**kwargs: Any) -> dict[str, object]:
        sent = kwargs["request"]
        response: dict[str, object] = {
            "schema": native_guard_store._RESULT_SCHEMA,
            "request_id": sent["request_id"],
            "request_sha256": "sha256:"
            + native_guard_store._canonical_request_sha256(native_guard_store._digest_material(sent)),
            "status": "ok",
            "code": "ok",
            "payload": payload,
        }
        if application_error or (bad and malformed.startswith("error-")):
            response.update(
                status="error",
                code="native_guard_store_runtime_error",
                payload={"message": "fixture store error"},
            )
        if bad:
            if malformed == "payload":
                response["payload"] = {}
            elif malformed == "envelope":
                response["code"] = "invalid"
            elif malformed == "success-generation":
                response["outbox_generation"] = 1
            elif malformed == "error-null-code":
                response["code"] = None
            elif malformed == "error-ok-code":
                response["code"] = "ok"
            elif malformed == "error-unknown-code":
                response["code"] = "native_guard_store_unknown_error"
            elif malformed == "error-payload":
                response["payload"] = []
            elif malformed == "error-message":
                response["payload"] = {"message": 1}
            elif malformed == "error-generation":
                response["outbox_generation"] = 1
            elif malformed == "error-extra":
                response["extra"] = "unexpected"
            elif malformed == "error-missing-field":
                response.pop("payload")
        return response

    monkeypatch.setattr(native_guard_store, "_resident_request", request)

    def read() -> tuple[Any, int | None]:
        return native_guard_store.native_guard_store_call(
            store_path=tmp_path / "guard.db",
            guard_home=tmp_path,
            source="default",
            method="cloud_cli_status",
            args={"managed": False, "generated_at": now},
            deadline_monotonic=native_guard_store.time.monotonic() + 30,
        )

    native_runtime_resilience.native_record_resident_failure(identity, tmp_path, reason="native_previous_failure")
    with pytest.raises(NativeGuardStoreUnavailable):
        read()
    health = native_runtime_resilience.native_runtime_health_snapshot(identity, tmp_path)
    assert health.state == "degraded"
    assert health.consecutive_failures == health.resident_failures == 2
    assert health.reason == (
        "native_guard_store_cloud_cli_status_invalid" if malformed == "payload" else "native_guard_store_response_invalid"
    )

    bad = False
    assert read() == (payload, None)
    recovered = native_runtime_resilience.native_runtime_health_snapshot(identity, tmp_path)
    assert recovered.state == "healthy"
    assert recovered.consecutive_failures == 0
    assert recovered.resident_failures == 2

    # A genuine bound application error is still an answer from the resident.
    native_runtime_resilience.native_record_resident_failure(identity, tmp_path, reason="native_previous_failure")
    application_error = True
    with pytest.raises(RuntimeError, match="fixture store error"):
        read()
    health = native_runtime_resilience.native_runtime_health_snapshot(identity, tmp_path)
    assert health.state == "healthy"
    assert health.consecutive_failures == 0
    assert health.resident_failures == 3


@pytest.mark.parametrize(
    "mode, missing_frame",
    [
        ("predispatch", False),
        ("no-frame", True),
        ("malformed", False),
        ("wrong-schema", False),
        ("wrong-id", False),
        ("wrong-digest", False),
        ("unknown-status", False),
        ("bound-error", False),
        ("other-method", False),
    ],
)
def test_verification_missing_transport_frame_requires_attempt_and_no_received_frame(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, missing_frame: bool
) -> None:
    from tests.workspace_fix_transport_frame_support import assert_verification_missing_transport_frame

    assert_verification_missing_transport_frame(tmp_path, monkeypatch, mode, missing_frame)
