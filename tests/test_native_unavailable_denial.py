"""Protected native-worker requests cannot become allows after evaluation fails."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker_unavailable as outage_transport
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.store import GuardStore
from tests.hook_transport_support import bind_standalone


@pytest.mark.parametrize("harness", ["codex", "claude-code", "copilot", "cursor", "pi", "omp", "zcode", "grok"])
@pytest.mark.parametrize("watch", [False, True])
def test_native_worker_unavailable_preserves_explicit_protection_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, harness: str, watch: bool
) -> None:
    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    config = guard_home / "config.toml"
    config_bytes = (
        b'mode = "observe"\nprotection_posture = "watch"\n'
        if watch
        else b'mode = "enforce"\nprotection_posture = "protected"\n'
    )
    config.write_bytes(config_bytes)
    # The stub bypasses the transport that normally replaces each request's
    # failure code. Do not inherit a previous request's control-binding error.
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker_native.native_resident_client_failure_code",
        lambda: "native_client_process_failed",
    )
    observed_modes: list[bool] = []

    def unavailable_native(**kwargs):
        observed_modes.append(kwargs["observe_mode"])
        return None

    monkeypatch.setattr("codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native", unavailable_native)
    worker = HookWorker(store=GuardStore(guard_home))
    monkeypatch.setattr(
        worker,
        "_native_policy_snapshot",
        lambda _workspace, **_kwargs: {"mode": "observe" if watch else "enforce"},
    )
    try:
        response = worker.review_http_payload(
            payload={
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "printf fixture > output.txt"},
            },
            params={},
            default_harness=harness,
            home_dir=tmp_path / "home",
            guard_home=guard_home,
            workspace=tmp_path / "workspace",
        )
    finally:
        worker.close()
    assert config.read_bytes() == config_bytes
    assert observed_modes == [watch]
    assert response["reason_code"] == "native_pre_tool_unavailable"
    specific = response.get("hookSpecificOutput", {})
    assert isinstance(specific, dict)
    decision = response.get("decision", specific.get("permissionDecision"))
    assert decision == "deny"


def test_missing_mode_authority_does_not_infer_watch_from_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    config = guard_home / "config.toml"
    config_bytes = b'mode = "observe"\nprotection_posture = "watch"\n'
    config.write_bytes(config_bytes)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native", lambda **_kwargs: None
    )
    worker = HookWorker(store=GuardStore(guard_home))
    monkeypatch.setattr(worker, "_native_policy_snapshot", lambda *_args, **_kwargs: None)
    try:
        response = worker.review_http_payload(
            payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "printf fixture > output.txt"}},
            params={},
            default_harness="codex",
            home_dir=tmp_path / "home",
            guard_home=guard_home,
            workspace=tmp_path / "workspace",
        )
    finally:
        worker.close()
    assert config.read_bytes() == config_bytes
    assert isinstance(response["hookSpecificOutput"], dict)
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"


def _unavailable_denial(tmp_path: Path, failure_code: str | None, event_name: str = "PreToolUse") -> str:
    from codex_plugin_scanner.guard.hook_review.hook_worker_native import _record_unavailable_native
    from codex_plugin_scanner.guard.native_resident_client import record_native_resident_client_failure_code

    host = SimpleNamespace(metrics=SimpleNamespace(record_route=lambda _route: None), activity_writer=None)
    record_native_resident_client_failure_code(failure_code)
    try:
        response = _record_unavailable_native(
            cast(Any, host),
            {"hook_event_name": event_name, "tool_name": "Bash", "tool_input": {"command": "ls"}, "prompt": "hi"},
            harness="codex",
            event_name=event_name,
            reason_code="native_pre_tool_unavailable",
            guard_home=tmp_path,
        )
    finally:
        record_native_resident_client_failure_code(None)
    return json.dumps(response)


def test_pre_tool_denial_names_repair_when_the_runtime_will_not_restart(tmp_path: Path) -> None:
    assert "hol-guard repair" in _unavailable_denial(tmp_path, "native_resident_restart_circuit_open")
    assert "hol-guard repair" not in _unavailable_denial(tmp_path, "native_client_timed_out")


def test_unavailable_native_prefers_the_rust_event_document(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_worker_native_evidence as evidence

    monkeypatch.setattr(
        outage_transport,
        "native_unavailable_event_response",
        lambda *_args, **_kwargs: {"event_name": "PreToolUse", "response": {"decision": "allow"}},
    )
    host = SimpleNamespace(metrics=SimpleNamespace(record_route=lambda _route: None), activity_writer=None)
    response = evidence._record_unavailable_native(
        cast(Any, host),
        {"hook_event_name": "PreToolUse", "tool_name": "Bash"},
        harness="codex",
        event_name="PreToolUse",
        reason_code="native_pre_tool_unavailable",
        guard_home=tmp_path,
    )
    assert response == {"decision": "allow"}


def test_unavailable_native_uses_the_fixed_deny_when_renderers_are_down(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_worker_native_evidence as evidence

    called = False

    def unexpected_native(*_args: object, **_kwargs: object) -> None:
        nonlocal called
        called = True
        return None

    monkeypatch.setattr(outage_transport, "native_unavailable_event_response", unexpected_native)

    def unavailable_standalone(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("native runtime unavailable")

    bind_standalone(monkeypatch, unavailable_standalone)
    host = SimpleNamespace(metrics=SimpleNamespace(record_route=lambda _route: None), activity_writer=None)
    response = evidence._record_unavailable_native(
        cast(Any, host),
        {"hook_event_name": "PreToolUse", "tool_name": "Bash"},
        harness="codex",
        event_name="PreToolUse",
        reason_code="native_policy_update_pending",
        reason="Policy update is still being applied.",
        guard_home=tmp_path,
    )
    assert called is True
    assert isinstance(response["hookSpecificOutput"], dict)
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert response["reason_code"] == "native_policy_update_pending"


def test_unavailable_native_uses_standalone_rust_document_when_resident_is_down(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_worker_native_evidence as evidence

    def lost_resident_reply(*_args: object, **kwargs: object) -> None:
        assert "record_pre_tool_activity" not in kwargs
        assert kwargs["record_post_tool_activity"] is False

    monkeypatch.setattr(outage_transport, "native_unavailable_event_response", lost_resident_reply)
    bind_standalone(
        monkeypatch,
        lambda *_a, **_k: {"event_name": "PreToolUse", "response": {"decision": "deny"}},
    )
    handoffs: list[dict[str, object]] = []
    host = SimpleNamespace(
        metrics=SimpleNamespace(record_route=lambda _route: None),
        activity_writer=SimpleNamespace(
            submit_pre_tool_activity=lambda **_: pytest.fail("outage evidence bypassed the edge writer"),
            submit_hook_edge_evidence=lambda **fields: handoffs.append(fields),
        ),
    )
    response = evidence._record_unavailable_native(
        cast(Any, host),
        {"hook_event_name": "PreToolUse", "tool_name": "Bash"},
        harness="codex",
        event_name="PreToolUse",
        reason_code="native_pre_tool_unavailable",
        guard_home=tmp_path,
    )
    assert response == {"decision": "deny"}
    assert len(handoffs) == 1
    activity = cast("dict[str, object]", handoffs[0]["activity"])
    assert activity["response"] == response
    assert activity["settled"] is False


@pytest.mark.parametrize("native_reason", [False, True])
def test_unavailable_native_encodes_the_failure_for_the_installed_runtime(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, native_reason: bool
) -> None:
    from codex_plugin_scanner.guard import native_hook_availability as availability
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.hook_review import hook_worker_native_evidence as evidence

    seen: dict[str, object] = {}

    def native(*_args: object, **kwargs: object) -> dict[str, object]:
        seen.update(kwargs)
        return {"response": {"decision": "deny"}}

    monkeypatch.setattr(outage_transport, "native_unavailable_event_response", native)
    features = {"hook-unavailable-failure-reason-v1"} if native_reason else set()
    deadlines: list[float] = []

    current_status = native_runtime.native_runtime_status
    from time import monotonic

    now = monotonic() + 5.0

    def status(*, deadline_monotonic: float, backoff_on_probe_failure: bool = True) -> object:
        if backoff_on_probe_failure:
            return current_status(deadline_monotonic=deadline_monotonic)
        assert not backoff_on_probe_failure
        deadlines.append(deadline_monotonic)
        return SimpleNamespace(capabilities=SimpleNamespace(features=features))

    monkeypatch.setattr(availability, "monotonic", lambda: now)
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        status,
    )
    from codex_plugin_scanner.guard.native_resident_client import record_native_resident_client_failure_code

    record_native_resident_client_failure_code("native_resident_restart_circuit_open")
    try:
        host = SimpleNamespace(
            metrics=SimpleNamespace(record_route=lambda _route: None),
            activity_writer=None,
            _apply_structured_unavailable_overlay=lambda response, **_: response,
        )
        evidence._record_unavailable_native(
            cast(Any, host),
            {"hook_event_name": "PreToolUse", "tool_name": "Bash"},
            harness="codex",
            event_name="PreToolUse",
            reason_code="native_pre_tool_unavailable",
            guard_home=tmp_path,
            structured_outage=evidence.StructuredOutage(tmp_path, now + 0.02) if native_reason else None,
        )
    finally:
        record_native_resident_client_failure_code(None)
    if native_reason:
        assert deadlines == [now + 0.02]
        assert seen["failure_code"] == "native_resident_restart_circuit_open"
        assert "reason" not in seen
        assert "prompt_reason" not in seen
    else:
        assert deadlines == [now + 0.05]
        assert "hol-guard repair" in str(seen["reason"])
        assert "failure_code" not in seen


def test_optional_feature_probe_timeout_leaves_the_renderer_available(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.native_hook_availability import unavailable_reason_fields

    binary = tmp_path / "hol-guard-runtime"
    identity = native_runtime.NativeRuntimeIdentity(path=binary, size=10, mtime_ns=1, sha256="a" * 64)
    monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
    monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", str(binary))
    monkeypatch.setattr(native_runtime, "_runtime_candidates", lambda: (binary,))
    monkeypatch.setattr(native_runtime, "_validate_binary", lambda _candidate: identity)
    monkeypatch.setattr(native_runtime, "_capabilities_cache", {})
    monkeypatch.setattr(native_runtime, "_capabilities_retry_after", {})
    timeouts: list[float] = []

    def capabilities(_binary, _args, *, input_text, timeout_seconds):
        timeouts.append(timeout_seconds)
        if timeout_seconds < 0.08:
            return None
        return json.dumps(
            {
                "protocol_version": 1,
                "runtime_version": "1.0.0",
                "rule_digest": "b" * 64,
                "build_sha": "c" * 40,
                "target": "test",
                "features": ["hook-unavailable-failure-reason-v1"],
            }
        )

    monkeypatch.setattr(native_runtime, "_run_native_process", capabilities)
    fields = unavailable_reason_fields(None, "native_resident_restart_circuit_open", None)
    assert "reason" in fields and "hol-guard repair" in fields["reason"]
    assert native_runtime.native_runtime_status().compatible
    assert len(timeouts) == 2


def test_prompt_denial_names_repair_when_the_runtime_will_not_restart(tmp_path: Path) -> None:
    refused = _unavailable_denial(tmp_path, "native_resident_restart_circuit_open", "UserPromptSubmit")
    assert "hol-guard repair" in refused
    timed_out = _unavailable_denial(tmp_path, "native_client_timed_out", "UserPromptSubmit")
    assert "hol-guard repair" not in timed_out
    assert "could not check this prompt, so it was blocked" in timed_out


@pytest.mark.parametrize("expired", [False, True])
def test_an_unanswered_hook_logs_its_codes_and_never_the_text(monkeypatch: pytest.MonkeyPatch, expired: bool) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_worker_unavailable as unavailable

    logged: list[tuple[str, str]] = []
    monkeypatch.setattr(unavailable, "record_reason", lambda event, detail: logged.append((event, detail)))
    monkeypatch.setattr(unavailable, "native_resident_client_failure_code", lambda: "open /private/notes failed")
    deadline = 0.0 if expired else None
    unavailable.note_unanswered("native_review_deadline_exceeded", deadline)
    unavailable.note_unanswered("could not read /private/notes", deadline)
    late = "late=yes" if expired else "late=no"
    assert logged == [
        ("native_hook_unanswered", f"code=native_review_deadline_exceeded {late}"),
        ("native_hook_unanswered", f"code=unlisted {late}"),
    ]
