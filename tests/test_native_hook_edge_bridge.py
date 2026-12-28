from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.native_hook_edge import review_raw_hook_native
from codex_plugin_scanner.guard.native_runtime import (
    NativeRuntimeCapabilities,
    NativeRuntimeIdentity,
    NativeRuntimeStatus,
)
from tests.test_native_hook_edge import _edge_result


@pytest.mark.parametrize("event", ["PreToolUse", "PostToolUse", "Stop"])
def test_raw_hook_bridge_refuses_a_resident_whose_edge_does_not_check_itself(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    event: str,
) -> None:
    # Python no longer re-checks the edge result or receipt, so a resident that
    # predates the edge self-check must never be asked, even in force mode.
    runtime = tmp_path / "hol-guard-runtime"
    runtime.write_bytes(b"runtime")
    identity = NativeRuntimeIdentity(
        path=runtime,
        size=runtime.stat().st_size,
        mtime_ns=runtime.stat().st_mtime_ns,
        sha256="a" * 64,
    )
    capabilities = NativeRuntimeCapabilities(
        protocol_version=1,
        runtime_version="older",
        rule_digest="b" * 64,
        build_sha="c" * 40,
        target="test",
        features=(
            "hook-envelope-v2",
            "hook-harness-response-v1",
            "native-resident-client-v1",
            "pre-tool-generic-authority-v1",
            "git-execution-context-v1",
        ),
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_edge.native_runtime_status",
        lambda: NativeRuntimeStatus(
            mode="force",
            available=True,
            compatible=True,
            reason="ready",
            identity=identity,
            capabilities=capabilities,
        ),
    )
    calls: list[dict[str, object]] = []

    def fake_client(**kwargs: object) -> bytes:
        calls.append(kwargs)
        return json.dumps(_edge_result(), separators=(",", ":")).encode()

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_edge.native_resident_client_request",
        fake_client,
    )
    result = review_raw_hook_native(
        payload={"hook_event_name": event, "tool_input": {"command": "pwd"}},
        harness="claude",
        event=event,
        guard_home=tmp_path,
        home_dir=tmp_path,
        cwd=tmp_path,
        source_ref_external_allowed=False,
        observe_mode=False,
        deadline=None,
        policy_snapshot={"generation": 1},
    )
    assert result is None
    assert not calls


@pytest.mark.parametrize("request_id", [None, "request-1", "different-request"])
@pytest.mark.parametrize("execution_context_supported", [True, False])
def test_raw_hook_bridge_preserves_payload_for_rust_parsing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    request_id: str | None,
    execution_context_supported: bool,
) -> None:
    runtime = tmp_path / "hol-guard-runtime"
    runtime.write_bytes(b"runtime")
    identity = NativeRuntimeIdentity(
        path=runtime,
        size=runtime.stat().st_size,
        mtime_ns=runtime.stat().st_mtime_ns,
        sha256="a" * 64,
    )
    capabilities = NativeRuntimeCapabilities(
        protocol_version=1,
        runtime_version="test",
        rule_digest="b" * 64,
        build_sha="c" * 40,
        target="test",
        features=(
            "hook-envelope-v2",
            "hook-harness-response-v1",
            "edge-self-check-v1",
            "native-resident-client-v1",
            "pre-tool-generic-authority-v1",
            *(["git-execution-context-v1"] if execution_context_supported else []),
        ),
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_edge.native_runtime_status",
        lambda: NativeRuntimeStatus(
            mode="auto",
            available=True,
            compatible=True,
            reason="ready",
            identity=identity,
            capabilities=capabilities,
        ),
    )
    captured: dict[str, object] = {}
    projected = {"path": "/caller/bin", "environment_names": [], "environment_digest": "e" * 64}
    projection_deadlines: list[float] = []

    def project(*, deadline: float) -> dict[str, object]:
        projection_deadlines.append(deadline)
        return projected

    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_edge.current_hook_execution_environment", project)

    def fake_client(**kwargs: object) -> bytes:
        captured.update(kwargs)
        return json.dumps(_edge_result(), separators=(",", ":")).encode()

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_edge.native_resident_client_request",
        fake_client,
    )
    raw_payload: dict[str, object] = {
        "hook_event_name": "PreToolUse",
        "tool_input": {"command": "pwd"},
    }
    result = review_raw_hook_native(
        payload=raw_payload,
        harness="claude",
        event="PreToolUse",
        guard_home=tmp_path,
        home_dir=tmp_path,
        cwd=tmp_path,
        source_ref_external_allowed=False,
        observe_mode=False,
        deadline=None,
        policy_snapshot={"generation": 1},
        request_id=request_id,
    )
    if not execution_context_supported:
        assert result is None
        assert not captured
        assert not projection_deadlines
        return
    assert result == (_edge_result() if request_id != "different-request" else None)
    encoded = captured["payload"]
    assert isinstance(encoded, bytes)
    envelope = json.loads(encoded)
    assert envelope["raw_payload"] == raw_payload
    assert envelope["source"]["execution_environment"] == projected
    assert projection_deadlines == [captured["deadline_monotonic"]]
    assert envelope["harness"] == "claude"
    assert envelope["event"] == "PreToolUse"
    assert envelope["request_id"] == request_id
    assert captured["raw_hook_envelope"] is True

    for invalid_value in ({"not", "json"}, float("nan")):
        captured.clear()
        invalid_payload = {**raw_payload, "invalid": invalid_value}
        assert (
            review_raw_hook_native(
                payload=invalid_payload,
                harness="claude",
                event="PreToolUse",
                guard_home=tmp_path,
                home_dir=tmp_path,
                cwd=tmp_path,
                source_ref_external_allowed=False,
                observe_mode=False,
                deadline=None,
                policy_snapshot={"generation": 1},
            )
            is None
        )
        assert captured == {}


@pytest.mark.parametrize("rules", (False, True))
def test_a_custom_rule_check_gets_its_own_allowance_past_the_review_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rules: bool
) -> None:
    runtime = tmp_path / "hol-guard-runtime"
    runtime.write_bytes(b"runtime")
    identity = NativeRuntimeIdentity(
        path=runtime, size=runtime.stat().st_size, mtime_ns=runtime.stat().st_mtime_ns, sha256="a" * 64
    )
    capabilities = NativeRuntimeCapabilities(
        protocol_version=1,
        runtime_version="test",
        rule_digest="b" * 64,
        build_sha="c" * 40,
        target="test",
        features=(
            "hook-envelope-v2",
            "hook-harness-response-v1",
            "edge-self-check-v1",
            "native-resident-client-v1",
            "pre-tool-generic-authority-v1",
            "git-execution-context-v1",
            "edge-local-cli-rule-v1",
            "edge-local-cli-rule-stamp-v1",
        ),
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_edge.native_runtime_status",
        lambda: NativeRuntimeStatus(
            mode="auto", available=True, compatible=True, reason="ready", identity=identity, capabilities=capabilities
        ),
    )
    captured: dict[str, object] = {}

    def fake_client(**kwargs: object) -> bytes:
        captured.update(kwargs)
        return json.dumps(_edge_result(), separators=(",", ":")).encode()

    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_edge.native_resident_client_request", fake_client)
    deadline = time.monotonic() + 1.0
    review_raw_hook_native(
        payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "pwd"}},
        harness="claude",
        event="PreToolUse",
        guard_home=tmp_path,
        home_dir=tmp_path,
        cwd=tmp_path,
        source_ref_external_allowed=False,
        observe_mode=False,
        deadline=deadline,
        policy_snapshot={"generation": 1},
        local_cli_rules={"store_path": str(tmp_path / "guard.db"), "user_home": str(tmp_path), "env": {}}
        if rules
        else None,
    )
    envelope = json.loads(captured["payload"])
    assert envelope["deadline_budget_ms"] <= 1_000
    assert captured["deadline_monotonic"] == deadline + (5.0 if rules else 0.0)


@pytest.mark.parametrize(("advertised", "facts"), [(False, False), (True, False), (True, True)])
def test_a_review_evidence_request_needs_a_resident_that_proves_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, advertised: bool, facts: bool
) -> None:
    # The daemon reads a review's approval binding only from the edge, so a
    # resident without that proof cannot answer a tool call at all.
    runtime = tmp_path / "hol-guard-runtime"
    runtime.write_bytes(b"runtime")
    identity = NativeRuntimeIdentity(
        path=runtime, size=runtime.stat().st_size, mtime_ns=runtime.stat().st_mtime_ns, sha256="a" * 64
    )
    capabilities = NativeRuntimeCapabilities(
        protocol_version=1,
        runtime_version="test",
        rule_digest="b" * 64,
        build_sha="c" * 40,
        target="test",
        features=(
            "hook-envelope-v2",
            "hook-harness-response-v1",
            "edge-self-check-v1",
            "native-resident-client-v1",
            "pre-tool-generic-authority-v1",
            "git-execution-context-v1",
            "edge-local-cli-rule-v1",
            "edge-local-cli-rule-stamp-v1",
            *(["edge-review-evidence-v1"] if advertised else []),
            *(["edge-review-payload-facts-v1"] if facts else []),
        ),
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_edge.native_runtime_status",
        lambda: NativeRuntimeStatus(
            mode="auto", available=True, compatible=True, reason="ready", identity=identity, capabilities=capabilities
        ),
    )
    captured: dict[str, object] = {}

    def fake_client(**kwargs: object) -> bytes:
        captured.update(kwargs)
        return json.dumps(_edge_result(), separators=(",", ":")).encode()

    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_edge.native_resident_client_request", fake_client)
    review_raw_hook_native(
        payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "pwd"}},
        harness="claude",
        event="PreToolUse",
        guard_home=tmp_path,
        home_dir=tmp_path,
        cwd=tmp_path,
        source_ref_external_allowed=False,
        observe_mode=False,
        deadline=time.monotonic() + 1.0,
        policy_snapshot={"generation": 1},
        local_cli_rules={
            "store_path": str(tmp_path / "guard.db"),
            "user_home": str(tmp_path),
            "env": {},
            "exact_action_control_digest": "d" * 64,
        },
    )
    if not (advertised and facts):
        assert captured == {}
        return
    rules = json.loads(captured["payload"])["local_cli_rules"]
    assert rules["exact_action_control_digest"] == "d" * 64
    assert rules["review_payload_facts"] is True
