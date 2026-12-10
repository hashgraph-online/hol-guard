from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import cast

from codex_plugin_scanner.guard import native_local_cli_reallow as reallow
from codex_plugin_scanner.guard import native_store_policy
from codex_plugin_scanner.guard.native_context import _canonical_request_sha256
from codex_plugin_scanner.guard.store import GuardStore


def _bound_response(request: dict[str, object], *, status: str, code: str, payload: object) -> dict[str, object]:
    return {
        "schema": "guard-local-cli-reallow-result.v1",
        "request_id": request["request_id"],
        "request_sha256": "sha256:" + _canonical_request_sha256(request),
        "status": status,
        "code": code,
        "payload": payload,
    }


def test_bound_refusal_and_store_failure_have_distinct_resident_health(monkeypatch, tmp_path: Path) -> None:
    identity = SimpleNamespace(sha256="a" * 64)
    successes: list[str] = []
    failures: list[str] = []
    monkeypatch.setattr(native_store_policy, "native_runtime_status", lambda: SimpleNamespace(identity=identity))
    monkeypatch.setattr(native_store_policy, "native_record_resident_success", lambda *_args: successes.append("ok"))
    monkeypatch.setattr(
        native_store_policy,
        "native_record_resident_failure",
        lambda *_args, **kwargs: failures.append(kwargs["reason"]),
    )
    request: dict[str, object] = {"request_id": "reallow-test", "schema": "guard-local-cli-reallow-request.v1"}
    refusal = _bound_response(
        request,
        status="error",
        code="native_local_cli_reallow_revision_conflict",
        payload=None,
    )
    assert (
        native_store_policy._payload(
            refusal,
            request,
            tmp_path,
            failure_reason="native_local_cli_reallow_binding",
            bound_error_failure_codes={"native_local_cli_reallow_store_unavailable"},
        )
        is None
    )
    store_failure = _bound_response(
        request,
        status="error",
        code="native_local_cli_reallow_store_unavailable",
        payload=None,
    )
    assert (
        native_store_policy._payload(
            store_failure,
            request,
            tmp_path,
            failure_reason="native_local_cli_reallow_binding",
            bound_error_failure_codes={"native_local_cli_reallow_store_unavailable"},
        )
        is None
    )
    assert successes == ["ok"]
    assert failures == ["native_local_cli_reallow_binding"]


def test_reallow_bridge_passes_existing_store_to_prerequisite(monkeypatch, tmp_path: Path) -> None:
    store = cast(GuardStore, cast(object, SimpleNamespace(guard_home=tmp_path, path=tmp_path / "guard.db")))
    captured: list[object] = []
    monkeypatch.setattr(
        reallow,
        "ensure_resident_prerequisite",
        lambda guard_home, *, store: captured.extend((guard_home, store)) or True,
    )
    monkeypatch.setattr(reallow.store_storage_gate, "hold_storage_gate", lambda *_args, **_kwargs: nullcontext())
    monkeypatch.setattr(reallow, "_resident_request", lambda **_kwargs: None)
    monkeypatch.setattr(reallow, "_payload", lambda *_args, **_kwargs: {"status": "unchanged"})

    assert reallow.native_local_cli_reallow(
        store,
        phase="reallow",
        request_id="request-1",
        now="2026-12-07T00:00:00Z",
    ) == {"status": "unchanged"}
    assert captured == [tmp_path, store]


def test_malformed_phase_payload_counts_as_invalid(monkeypatch, tmp_path: Path) -> None:
    identity = SimpleNamespace(sha256="b" * 64)
    failures: list[str] = []
    monkeypatch.setattr(native_store_policy, "native_runtime_status", lambda: SimpleNamespace(identity=identity))
    monkeypatch.setattr(
        native_store_policy,
        "native_record_resident_failure",
        lambda *_args, **kwargs: failures.append(kwargs["reason"]),
    )
    request: dict[str, object] = {"request_id": "reallow-test", "schema": "guard-local-cli-reallow-request.v1"}
    response = _bound_response(request, status="ok", code="ok", payload={"status": "allowed"})
    assert (
        native_store_policy._payload(
            response,
            request,
            tmp_path,
            failure_reason="native_local_cli_reallow_binding",
            payload_validator=lambda value: reallow._phase_payload_valid(value, "reallow"),
        )
        is None
    )
    assert failures == ["native_local_cli_reallow_binding"]
