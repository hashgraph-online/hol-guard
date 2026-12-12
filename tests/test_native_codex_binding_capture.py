"""Native Codex binding capture client transport and diagnostic joins."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_codex_binding_capture as capture


def _patch_exchange(monkeypatch: pytest.MonkeyPatch, handler: Callable[[Path, dict[str, object]], object]) -> None:
    monkeypatch.setattr(capture, "_exchange", handler)


def test_exchange_rejects_unbound_or_failed_runtime_replies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(capture, "ensure_resident_prerequisite", lambda _home: True)
    replies: list[dict[str, object] | None] = []

    def resident(**kwargs: object) -> dict[str, object] | None:
        request = kwargs["request"]
        assert isinstance(request, dict)
        assert kwargs["operation"] == "codex_binding_capture"
        assert kwargs["required_feature"] == capture.BINDING_CAPTURE_FEATURE
        assert kwargs["record_resilience"] is False
        reply = replies.pop(0)
        if reply is not None and reply.get("request_id") == "echo":
            reply = {**reply, "request_id": request["request_id"]}
        if reply is not None and reply.get("request_sha256") == "echo":
            reply = {**reply, "request_sha256": "sha256:" + capture._canonical_request_sha256(request)}
        return reply

    monkeypatch.setattr(capture, "_resident_request", resident)
    good = {
        "schema": "guard-codex-binding-capture-result.v1",
        "request_id": "echo",
        "request_sha256": "echo",
        "status": "ok",
        "code": "ok",
        "payload": {"recorded": True},
    }
    replies.extend([good, {**good, "request_sha256": "sha256:" + "0" * 64}, {**good, "status": "error"}, None])
    command: dict[str, object] = {"kind": "bridge"}
    assert capture._exchange(tmp_path, command) == {"recorded": True}
    assert capture._exchange(tmp_path, command) is None
    assert capture._exchange(tmp_path, command) is None
    assert capture._exchange(tmp_path, command) is None


def test_init_and_join_keep_the_key_in_the_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, object]] = []

    def answer(_home: Path, command: dict[str, object]) -> object:
        seen.append(command)
        if command["kind"] == "init_marker":
            return {"session": {"run_id": "run-1", "key_id": "k" * 32}}
        return {"result": {"status": "bound"}}

    _patch_exchange(monkeypatch, answer)
    assert capture.initialize_capture_marker(tmp_path, run_id="run-1", expires_at=1) == {
        "run_id": "run-1",
        "key_id": "k" * 32,
    }
    assert capture.join_binding_records(tmp_path, [{"a": 1}, "x"]) == {"status": "bound"}
    assert seen[1] == {"kind": "join", "records": ['{"a":1}', '"x"']}
    assert capture.join_binding_records(tmp_path, [float("nan")]) is None


def test_unicode_payload_is_bounded_by_utf8_bytes() -> None:
    payload = capture._bounded_json({"text": "é" * 10922})
    assert payload is not None
    assert "\\u00e9" not in payload
    assert len(payload.encode("utf-8")) <= capture._MAX_TEXT_BYTES
    assert capture._bounded_json({"text": "é" * 32768}) is None


def test_join_serializes_only_enough_records_to_show_the_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, object]] = []

    def answer(_home: Path, command: dict[str, object]) -> object:
        seen.append(command)
        return {"result": {"status": "ambiguous"}}

    _patch_exchange(monkeypatch, answer)
    records: list[object] = [{"n": index} for index in range(400)]
    assert capture.join_binding_records(tmp_path, records) == {"status": "ambiguous"}
    encoded = seen[0]["records"]
    assert isinstance(encoded, list)
    assert len(encoded) == capture._JOIN_PROBE_RECORDS


def test_join_forwards_a_record_over_the_capture_ceiling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, object]] = []

    def answer(_home: Path, command: dict[str, object]) -> object:
        seen.append(command)
        return {"result": {"status": "invalid"}}

    _patch_exchange(monkeypatch, answer)
    bulky = {"text": "a" * (capture._MAX_TEXT_BYTES + 1)}
    assert capture.join_binding_records(tmp_path, [bulky, {"n": 1}]) == {"status": "invalid"}
    encoded = seen[0]["records"]
    assert isinstance(encoded, list)
    assert len(encoded) == 1
    assert len(encoded[0].encode("utf-8")) > capture._MAX_TEXT_BYTES


def test_join_rejects_a_record_that_cannot_fit_the_request(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []
    _patch_exchange(monkeypatch, lambda *args: calls.append(args))
    huge = {"text": "b" * capture._JOIN_RECORD_BYTES}
    assert capture.join_binding_records(tmp_path, [huge]) is None
    assert calls == []


def test_capture_timeouts_do_not_touch_enforcement_resilience(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_execution

    recorded: list[str] = []
    monkeypatch.setattr(
        native_execution,
        "native_record_resident_failure",
        lambda *_args, **_kwargs: recorded.append("failure"),
    )
    monkeypatch.setattr(
        native_execution,
        "native_record_resident_success",
        lambda *_args, **_kwargs: recorded.append("success"),
    )
    monkeypatch.setattr(native_execution, "native_resident_client_request", lambda **_kwargs: None)
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(sha256="ab", path=tmp_path / "runtime"),
        capabilities=SimpleNamespace(features={"resident-protocol-v2", capture.BINDING_CAPTURE_FEATURE}),
    )
    for _ in range(3):
        assert (
            native_execution._resident_request(
                operation="codex_binding_capture",
                request={},
                guard_home=tmp_path,
                timeout_seconds=0.2,
                required_feature=capture.BINDING_CAPTURE_FEATURE,
                record_resilience=False,
                status=status,
            )
            is None
        )
    assert recorded == []
    assert (
        native_execution._resident_request(
            operation="codex_binding_capture",
            request={},
            guard_home=tmp_path,
            timeout_seconds=0.2,
            required_feature=capture.BINDING_CAPTURE_FEATURE,
            status=status,
        )
        is None
    )
    assert recorded == ["failure"]
