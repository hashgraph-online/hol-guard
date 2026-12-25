"""Exact native workspace verification compatibility-marker transport."""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_execution, native_guard_store
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable


@pytest.mark.parametrize(
    ("method", "payload"),
    [
        ("workspace_fix_verification_pending", "workspace_fix_verification_unsupported"),
        ("verify_workspace_fix_proposals", "workspace_fix_verification_unsupported"),
        ("verify_workspace_fix_proposals", False),
        ("workspace_fix_verification_pending", "workspace_fix_verification_schema_missing"),
        ("verify_workspace_fix_proposals", "workspace_fix_verification_schema_missing"),
        ("list_workspace_fix_proposals", "workspace_fix_verification_schema_missing"),
    ],
)
@pytest.mark.parametrize("generation", [None, 0])
def test_verification_deferral_or_unsupported_marker_requires_no_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str, payload: object, generation: int | None
) -> None:
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "runtime", sha256="a" * 64),
        capabilities=SimpleNamespace(features=["resident-protocol-v2", native_guard_store.GUARD_STORE_FEATURE]),
    )
    monkeypatch.setattr(native_guard_store, "native_runtime_status", lambda: status)
    monkeypatch.setattr(native_guard_store, "ensure_resident_prerequisite", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(native_execution, "_isolated_environment", lambda: {})
    for module in (native_guard_store, native_execution):
        monkeypatch.setattr(module, "native_record_resident_success", lambda *_args, **_kwargs: None)
        monkeypatch.setattr(module, "native_record_resident_failure", lambda *_args, **_kwargs: None)

    def send(**kwargs: Any) -> bytes:
        request = json.loads(kwargs["payload"])["request"]
        reply = {
            "schema": native_guard_store._RESULT_SCHEMA,
            "request_id": request["request_id"],
            "request_sha256": "sha256:"
            + native_guard_store._canonical_request_sha256(native_guard_store._digest_material(request)),
            "status": "ok",
            "code": "ok",
            "payload": payload,
            "outbox_generation": generation,
        }
        return json.dumps(reply).encode()

    monkeypatch.setattr(native_execution, "native_resident_client_request", send)

    def call():
        return native_guard_store.native_guard_store_call(
            store_path=tmp_path / "guard.db",
            guard_home=tmp_path,
            source="default",
            method=method,
            args={},
            deadline_monotonic=time.monotonic() + 5,
        )

    wrong_method = (
        payload == "workspace_fix_verification_schema_missing" and method != "workspace_fix_verification_pending"
    )
    if generation is None and not wrong_method:
        assert call() == (payload, None)
    else:
        with pytest.raises(NativeGuardStoreUnavailable) as refusal:
            call()
        assert refusal.value.reason == "native_guard_store_response_invalid"
        assert refusal.value.missing_transport_frame is False


@pytest.mark.parametrize(
    ("frame", "missing", "uncertain"),
    [
        (None, True, False),
        (b'{"error":"native_evidence_submission_uncertain","retryable":false}', False, True),
        (b'{"error":"native_evidence_submission_uncertain","retryable":0}', False, False),
        (b'{"error":"native_evidence_submission_uncertain","retryable":true}', False, False),
        (b'{"error":"native_evidence_submission_uncertain"}', False, False),
        (b'{"error":"native_evidence_submission_uncertain","retryable":false,"extra":0}', False, False),
        (b'{"error":"native_evidence_submission_uncertain","retryable":true,"retryable":false}', False, False),
        (b'{"error":"native_resident_runtime_identity_mismatch","retryable":false}', False, False),
        (b'{"error":"native_client_auth_nonce_failed","retryable":false}', False, False),
        (b'{"schema":"wrong","error":"native_evidence_submission_uncertain","retryable":false}', False, False),
        (b'{"error":"native_evidence_submission_uncertain","retryable":false', False, False),
        (b"[]", False, False),
    ],
)
@pytest.mark.parametrize("method", ["verify_workspace_fix_proposals", "get_review_event_oauth_binding"])
def test_verification_distinguishes_missing_and_framed_uncertain_delivery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    frame: bytes | None,
    missing: bool,
    uncertain: bool,
    method: str,
) -> None:
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "runtime", sha256="a" * 64),
        capabilities=SimpleNamespace(features=["resident-protocol-v2", native_guard_store.GUARD_STORE_FEATURE]),
    )
    monkeypatch.setattr(native_guard_store, "native_runtime_status", lambda: status)
    monkeypatch.setattr(native_guard_store, "ensure_resident_prerequisite", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(native_execution, "_isolated_environment", lambda: {})
    successes: list[str] = []
    failures: list[str] = []

    def success(*_args: object, **_kwargs: object) -> None:
        successes.append("success")

    def failure(*_args: object, reason: str, **_kwargs: object) -> None:
        failures.append(reason)

    for module in (native_guard_store, native_execution):
        monkeypatch.setattr(module, "native_record_resident_success", success)
        monkeypatch.setattr(module, "native_record_resident_failure", failure)
    monkeypatch.setattr(native_execution, "native_resident_client_request", lambda **_kwargs: frame)
    monkeypatch.setattr(native_execution, "record_native_resident_error_frame", lambda _frame: None)

    with pytest.raises(NativeGuardStoreUnavailable) as refusal:
        native_guard_store.native_guard_store_call(
            store_path=tmp_path / "guard.db",
            guard_home=tmp_path,
            source="default",
            method=method,
            args={},
            deadline_monotonic=time.monotonic() + 5,
        )
    assert refusal.value.reason == "native_guard_store_unavailable"
    verification = method == "verify_workspace_fix_proposals"
    assert refusal.value.missing_transport_frame is (missing and verification)
    assert refusal.value.uncertain_frame is (uncertain and verification)
    assert not successes
    assert len(failures) == 1
