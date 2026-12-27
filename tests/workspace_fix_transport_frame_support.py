"""Transport delivery-frame proof for workspace verification."""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_execution, native_guard_store
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable

# pyright: reportAny=false, reportPrivateUsage=false, reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false, reportUnknownLambdaType=false


def assert_verification_missing_transport_frame(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, missing_frame: bool
) -> None:
    status = SimpleNamespace(
        available=mode != "predispatch",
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
    calls: list[dict[str, object]] = []

    def send(**kwargs: Any) -> bytes | None:
        request = json.loads(kwargs["payload"])["request"]
        calls.append(request)
        if mode in {"no-frame", "other-method"}:
            return None
        if mode == "malformed":
            return b"{"
        reply_status = "ok"
        if mode == "unknown-status":
            reply_status = "unknown"
        elif mode == "bound-error":
            reply_status = "error"
        reply = {
            "schema": "wrong" if mode == "wrong-schema" else native_guard_store._RESULT_SCHEMA,
            "request_id": "wrong" if mode == "wrong-id" else request["request_id"],
            "request_sha256": (
                "wrong"
                if mode == "wrong-digest"
                else "sha256:"
                + native_guard_store._canonical_request_sha256(native_guard_store._digest_material(request))
            ),
            "status": reply_status,
            "code": "native_guard_store_unavailable" if mode == "bound-error" else "ok",
            "payload": False,
        }
        return json.dumps(reply).encode()

    monkeypatch.setattr(native_execution, "native_resident_client_request", send)
    method = "get_review_event_oauth_binding" if mode == "other-method" else "verify_workspace_fix_proposals"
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
    assert refusal.value.missing_transport_frame is missing_frame
    assert len(calls) == (0 if mode == "predispatch" else 1)
