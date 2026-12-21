"""Legacy hook handoff may not start new settlement after its deadline."""

from __future__ import annotations

import pytest


@pytest.mark.parametrize(
    "late_answer",
    [None, {"worker_handoff": "approval"}, {"worker_handoff": "exact"}, {"worker_handoff": "rendered"}],
)
def test_legacy_handoff_timeout_keeps_only_completed_watch(
    monkeypatch: pytest.MonkeyPatch, late_answer: dict[str, object] | None
) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_hook_edge_envelope as envelope
    from codex_plugin_scanner.guard.mdm import runtime_request

    def timeout(_feature, _command, payload, **options):
        assert options["deadline"] == 10.2
        assert "tool_input" not in payload
        return late_answer

    monkeypatch.setattr(runtime_request, "runtime_answer", timeout)
    for recording, stamped, blocked, expected in (
        (True, True, False, "rendered"),
        (True, False, False, None),
        (True, True, True, None),
        (False, True, False, None),
    ):
        clock = iter([10.0, 10.3])
        monkeypatch.setattr(envelope, "time", SimpleNamespace(monotonic=lambda: next(clock)))
        edge = {"recording_only_response": stamped, "local_cli_rule_blocked": blocked, "tool_input": {}}
        assert envelope.pre_tool_handoff(edge, recording=recording, workspace=None, deadline=10.2) == expected


def test_legacy_handoff_timely_response_preserves_route(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_hook_edge_envelope as envelope
    from codex_plugin_scanner.guard.mdm import runtime_request

    def answer(_feature, _command, payload, **options):
        assert options["deadline"] == 10.2
        assert payload["requires_approval"] is True
        return {"worker_handoff": "approval"}

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    clock = iter([10.0, 10.1])
    monkeypatch.setattr(envelope, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    assert (
        envelope.pre_tool_handoff({"requires_approval": True}, recording=False, workspace=None, deadline=10.2)
        == "approval"
    )
