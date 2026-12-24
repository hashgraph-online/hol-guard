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


@pytest.mark.parametrize("method", ["workspace_fix_verification_pending", "verify_workspace_fix_proposals"])
@pytest.mark.parametrize("generation", [None, 0])
def test_verification_unsupported_marker_requires_no_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str, generation: int | None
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
            "payload": "workspace_fix_verification_unsupported",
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

    if generation is None:
        assert call() == ("workspace_fix_verification_unsupported", None)
    else:
        with pytest.raises(NativeGuardStoreUnavailable) as refusal:
            call()
        assert refusal.value.reason == "native_guard_store_response_invalid"
        assert refusal.value.missing_transport_frame is False
