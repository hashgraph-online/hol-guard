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
            features={native_guard_store.GUARD_STORE_FEATURE, native_guard_store.HEADLESS_RECEIPT_FEATURE}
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
