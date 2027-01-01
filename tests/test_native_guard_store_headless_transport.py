"""Headless writes clear resident health only for exact usable bound replies."""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_guard_store, native_runtime_resilience
from codex_plugin_scanner.guard.headless_receipt_facts import (
    _RESULT_KEY_BYTES,
    _RESULT_KEY_CATALOG,
    _canonical_catalog_bytes,
)
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable


@pytest.mark.parametrize("malformed", ["summary", "extra", "status", "generation", "marker-generation"])
def test_headless_receipt_health_requires_valid_summary_or_bound_no_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, malformed: str
) -> None:
    identity = "b" * 64
    facts = {"receipt_id": "fixture-receipt", "operation": "scan", "timestamp": "fixture-time", "cursor": None}
    summary = {"id": "fixture-receipt", "operation": "scan", "timestamp": "fixture-time", "status": "completed"}
    runtime_status = SimpleNamespace(
        identity=SimpleNamespace(sha256=identity),
        capabilities=SimpleNamespace(
            features={
                native_guard_store.GUARD_STORE_FEATURE,
                native_guard_store.HEADLESS_RECEIPT_FEATURE,
                native_guard_store.HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE,
            }
        ),
    )
    monkeypatch.setattr(native_guard_store, "native_runtime_status", lambda: runtime_status)
    monkeypatch.setattr(native_guard_store, "ensure_resident_prerequisite", lambda *_args, **_kwargs: True)
    calls = 0
    bad = True
    marker = False

    def request(**kwargs: Any) -> dict[str, object]:
        nonlocal calls
        calls += 1
        assert kwargs["expected_runtime_sha256"] == identity
        sent = kwargs["request"]
        result: dict[str, object] = {
            "schema": native_guard_store._RESULT_SCHEMA,
            "request_id": sent["request_id"],
            "request_sha256": "sha256:"
            + native_guard_store._canonical_request_sha256(native_guard_store._digest_material(sent)),
            "status": "ok",
            "code": "ok",
            "payload": "headless_receipt_unsupported" if marker else summary,
        }
        if bad:
            if malformed == "summary":
                result["payload"] = {"id": "different"}
            elif malformed == "extra":
                result["extra"] = True
            elif malformed == "status":
                result["code"] = "unexpected"
            elif malformed == "generation":
                result["outbox_generation"] = True
            elif malformed == "marker-generation":
                result.update(payload="headless_receipt_unsupported", outbox_generation=1)
        elif not marker:
            result["outbox_generation"] = 7
        return result

    monkeypatch.setattr(native_guard_store, "_resident_request", request)

    def write() -> tuple[Any, int | None]:
        return native_guard_store.native_guard_store_call(
            store_path=tmp_path / "guard.db",
            guard_home=tmp_path,
            source="default",
            method="record_headless_receipt",
            args={"facts": facts},
            deadline_monotonic=native_guard_store.time.monotonic() + 30,
        )

    native_runtime_resilience.native_record_resident_failure(identity, tmp_path, reason="native_previous_failure")
    with pytest.raises(NativeGuardStoreUnavailable):
        write()
    assert calls == 1
    health = native_runtime_resilience.native_runtime_health_snapshot(identity, tmp_path)
    assert health.consecutive_failures == health.resident_failures == 2
    assert health.reason == "native_guard_store_response_invalid"
    bad = False
    assert write() == (summary, 7)
    assert calls == 2
    assert native_runtime_resilience.native_runtime_health_snapshot(identity, tmp_path).consecutive_failures == 0
    native_runtime_resilience.native_record_resident_failure(identity, tmp_path, reason="native_previous_failure")
    marker = True
    assert write() == (native_guard_store.HEADLESS_RECEIPT_UNSUPPORTED, None)
    assert calls == 3
    assert native_runtime_resilience.native_runtime_health_snapshot(identity, tmp_path).consecutive_failures == 0


def test_catalog_binding_normalizes_only_checkout_line_endings() -> None:
    lf = _RESULT_KEY_BYTES
    crlf = lf.replace(b"\n", b"\r\n")
    assert hashlib.sha256(_canonical_catalog_bytes(lf)).hexdigest() == _RESULT_KEY_CATALOG
    assert hashlib.sha256(_canonical_catalog_bytes(crlf)).hexdigest() == _RESULT_KEY_CATALOG
    assert hashlib.sha256(_canonical_catalog_bytes(lf.replace(b"\n", b"\r"))).hexdigest() != _RESULT_KEY_CATALOG
    assert hashlib.sha256(_canonical_catalog_bytes(lf + b" ")).hexdigest() != _RESULT_KEY_CATALOG


def test_feature_without_bound_launcher_keeps_legacy_receipt_before_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.headless_receipts import record_headless_receipt

    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(sha256="c" * 64),
        capabilities=SimpleNamespace(features={native_guard_store.HEADLESS_RECEIPT_FEATURE}),
    )
    selections = []
    receipts = []

    def select():
        selections.append(status)
        return status

    class Store:
        def record_headless_receipt_facts(self, *_args, **_kwargs):
            pytest.fail("feature without a bound launcher must not dispatch current receipt")

        def add_receipt(self, receipt, *, selected_runtime_status):
            assert selected_runtime_status is status
            receipts.append(receipt)

    monkeypatch.setattr(native_runtime, "native_runtime_status", select)
    summary = record_headless_receipt(
        Store(),
        harness="package-firewall",
        operation="status",
        payload={},
        result={"package_shims": {}, "installed_managers": []},
        workspace_id=None,
    )
    assert selections == [status]
    assert len(receipts) == 1 and receipts[0].receipt_id == summary["id"]
    assert receipts[0].artifact_hash == "60fd550e25fe087fdde12eb61ad0c6bd0c217e9acfe98afc0832d8393c0dcf0a"


def test_consumer_persistence_binds_launcher_and_only_accepts_finite_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    identity = "a" * 64
    status = SimpleNamespace(
        identity=SimpleNamespace(sha256=identity),
        capabilities=SimpleNamespace(
            features={
                native_guard_store.GUARD_STORE_FEATURE,
                native_guard_store.CONSUMER_PERSISTENCE_FEATURE,
                native_guard_store.HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE,
            }
        ),
    )
    monkeypatch.setattr(native_guard_store, "native_runtime_status", lambda: status)
    monkeypatch.setattr(native_guard_store, "ensure_resident_prerequisite", lambda *a, **k: True)
    mode = "success"

    def request(**kwargs: Any) -> dict[str, object]:
        assert kwargs["expected_runtime_sha256"] == identity
        assert kwargs["required_feature"] == native_guard_store.CONSUMER_PERSISTENCE_FEATURE
        sent = kwargs["request"]
        result = {
            "schema": native_guard_store._RESULT_SCHEMA,
            "request_id": sent["request_id"],
            "request_sha256": "sha256:"
            + native_guard_store._canonical_request_sha256(native_guard_store._digest_material(sent)),
            "status": "ok",
            "code": "ok",
            "payload": None,
        }
        if mode == "marker":
            result["payload"] = "consumer_artifact_persistence_unsupported"
        elif mode == "marker-generation":
            result.update(payload="consumer_artifact_persistence_unsupported", outbox_generation=1)
        elif mode == "wrong-digest":
            result.update(payload="consumer_artifact_persistence_unsupported", request_sha256="wrong")
        elif mode == "raw-refusal":
            result.update(
                status="error",
                code="native_guard_store_invalid",
                payload={"message": "native_guard_store_method_unknown"},
            )
        elif mode == "unexpected":
            result["payload"] = {"unknown": True}
        return result

    monkeypatch.setattr(native_guard_store, "_resident_request", request)

    def write() -> tuple[Any, int | None]:
        return native_guard_store.native_guard_store_call(
            store_path=tmp_path / "guard.db",
            guard_home=tmp_path,
            source="guard",
            method="record_consumer_artifact_persistence",
            args={},
            deadline_monotonic=native_guard_store.time.monotonic() + 30,
        )

    assert write() == (None, None)
    mode = "marker"
    assert write() == (native_guard_store.CONSUMER_PERSISTENCE_UNSUPPORTED, None)
    for malformed in ("marker-generation", "wrong-digest", "raw-refusal", "unexpected"):
        mode = malformed
        with pytest.raises(NativeGuardStoreUnavailable):
            write()
