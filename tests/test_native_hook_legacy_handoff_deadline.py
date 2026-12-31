"""Legacy hook handoff may not start new settlement after its deadline."""

from __future__ import annotations

from pathlib import Path

import pytest


def test_legacy_handoff_timeout_keeps_only_completed_watch(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_hook_edge_envelope as envelope
    from codex_plugin_scanner.guard.mdm import runtime_request

    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_a, **_kw: pytest.fail("unexpected helper"))
    monkeypatch.setattr(envelope, "time", SimpleNamespace(monotonic=lambda: 10.3))
    for recording, stamped, blocked, expected in (
        (True, True, False, "rendered"),
        (True, False, False, None),
        (True, True, True, None),
        (False, True, False, None),
    ):
        edge = {"recording_only_response": stamped, "local_cli_rule_blocked": blocked, "tool_input": {}}
        assert envelope.pre_tool_handoff(edge, recording=recording, workspace=None, deadline=10.2) == expected


def test_legacy_handoff_timely_response_preserves_route(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_hook_edge_envelope as envelope
    from codex_plugin_scanner.guard.mdm import runtime_request

    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_a, **_kw: pytest.fail("unexpected helper"))
    monkeypatch.setattr(envelope, "time", SimpleNamespace(monotonic=lambda: 10.1))
    assert (
        envelope.pre_tool_handoff({"requires_approval": True}, recording=False, workspace=None, deadline=10.2)
        == "approval"
    )


@pytest.mark.parametrize(
    ("stamps", "expected"),
    [
        ({"local_cli_rule_blocked": True, "requires_approval": True}, "custom_block"),
        ({"recording_only_response": True, "requires_approval": True}, "rendered"),
        ({"requires_approval": True}, "approval"),
        ({"recording_only_response": 1, "exact_command_block": 0}, "exact_then_outage"),
        ({"exact_command_block": False}, "outage"),
        ({"containment_rewrite": "routed"}, "exact"),
        ({"containment_rewrite": "kept", "exact_command_block": False}, "rendered"),
        ({"$recording": True, "$workspace": False}, "exact_then_outage"),
    ],
)
def test_legacy_projection_preserves_denial_order(tmp_path: Path, stamps: dict[str, object], expected: str) -> None:
    from codex_plugin_scanner.guard.native_hook_edge_envelope import pre_tool_handoff

    edge = {"containment_route": "sink", **stamps}
    assert pre_tool_handoff(edge, recording=False, workspace=tmp_path) == expected


def test_exact_reply_requires_matching_facts_without_replaying_lookup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_hook_render as render
    from codex_plugin_scanner.guard.hook_review import hook_fail_closed
    from codex_plugin_scanner.guard.mdm import runtime_request

    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_a, **_kw: pytest.fail("unexpected helper"))
    denial = {"policy_action": "block"}
    monkeypatch.setattr(hook_fail_closed, "fail_closed_pre_tool", lambda *_a, **_kw: denial)
    store = SimpleNamespace(guard_home=tmp_path, policy_lookup_evidence=lambda: pytest.fail("unexpected lookup"))
    answer = {"facts_available": True, "command_available": False, "needs_lookup": False, "value": None}

    def check(required, deadline=None, **fields):
        replies = iter([("document", {**answer, **fields})])
        monkeypatch.setattr(render, "native_render_cli", lambda *_a, **_kw: next(replies))
        return render.native_allowed_exact_command_block_response(
            store, harness="cursor", payload={}, native_result={}, workspace=None, edge_hint=required, deadline=deadline
        )

    assert check(True).failure_code == "native_command_facts_unavailable"
    assert check(False) == render.NativeExactCommandBlockResult(None, True, False)
    assert check(False, 0.0).response == denial
    assert check(False, 0.0, completion="continue").response is None
    assert check(True, completion="continue").response == denial
    assert check(False, needs_lookup=True).failure_code == "native_payload_facts_unavailable"
    assert check(False, needs_lookup=0).response == denial
    assert check(False, value=[]).response == denial
    assert check(False, command_available=True, needs_lookup=True, completion="continue").failure_code is not None
