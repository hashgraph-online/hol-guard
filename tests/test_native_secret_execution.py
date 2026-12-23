from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from codex_plugin_scanner.guard import native_execution
from tests.support import native_secret_execution_transport as native_secret_execution


def _status(runtime: Path) -> SimpleNamespace:
    return SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=runtime, sha256="a" * 64),
        capabilities=SimpleNamespace(features=("resident-protocol-v2", "secret-exec-v1")),
    )


def test_secret_execution_accepts_only_metadata_result(monkeypatch, tmp_path: Path) -> None:
    runtime = tmp_path / "runtime"
    runtime.write_bytes(b"runtime")
    request = {
        "approval": {"schema": "guard-approval-consume-request.v3"},
        "broker": {"schema": "guard.secret-broker-request.v1"},
        "program": "fixture-secret-consumer",
        "args": [],
    }
    reply = {
        "ok": True,
        "schema": "guard.secret-exec-result.v1",
        "status": 0,
        "redacted": False,
        "binding_digest": "b" * 64,
    }
    monkeypatch.setattr(
        native_execution,
        "native_runtime_status",
        lambda: _status(runtime),
    )
    monkeypatch.setattr(
        native_execution,
        "native_resident_client_request",
        lambda **_kwargs: json.dumps(reply).encode(),
    )

    result = native_secret_execution.secret_execute_native(request, guard_home=tmp_path)

    assert result is not None
    assert result == reply
    assert "stdout" not in result
    assert "fixture-secret-value" not in json.dumps(result)


def test_secret_execution_rejects_value_bearing_reply(monkeypatch, tmp_path: Path) -> None:
    runtime = tmp_path / "runtime"
    runtime.write_bytes(b"runtime")
    monkeypatch.setattr(
        native_execution,
        "native_runtime_status",
        lambda: _status(runtime),
    )
    monkeypatch.setattr(
        native_execution,
        "native_resident_client_request",
        lambda **_kwargs: json.dumps(
            {
                "ok": True,
                "schema": "guard.secret-exec-result.v1",
                "status": 0,
                "redacted": False,
                "binding_digest": "b" * 64,
                "stdout": "fixture-secret-value",
            }
        ).encode(),
    )

    assert native_secret_execution.secret_execute_native({}, guard_home=tmp_path) is None


def test_secret_execution_rejects_malformed_metadata_types(monkeypatch, tmp_path: Path) -> None:
    runtime = tmp_path / "runtime"
    runtime.write_bytes(b"runtime")
    monkeypatch.setattr(native_execution, "native_runtime_status", lambda: _status(runtime))
    monkeypatch.setattr(
        native_execution,
        "native_resident_client_request",
        lambda **_kwargs: json.dumps(
            {
                "ok": True,
                "schema": "guard.secret-exec-result.v1",
                "status": False,
                "redacted": "false",
                "binding_digest": "b" * 64,
            }
        ).encode(),
    )

    assert native_secret_execution.secret_execute_native({}, guard_home=tmp_path) is None
