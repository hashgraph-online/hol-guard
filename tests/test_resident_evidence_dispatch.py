"""Evidence framing and direct native writer transport."""

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import resident_evidence_dispatch
from codex_plugin_scanner.guard.resident_evidence_dispatch import HOOK_EVIDENCE_EFFECTS, dispatch_hook_evidence


def test_framed_evidence_is_passed_to_the_daemon() -> None:
    effects: list[dict[str, object]] = []
    written: list[str] = []

    def write(*, event: str) -> None:
        written.append(event)

    context_handle = HOOK_EVIDENCE_EFFECTS.set((effects, True))
    try:
        dispatch_hook_evidence("submit_post_tool_activity", {"event": "PostToolUse"}, write)
    finally:
        HOOK_EVIDENCE_EFFECTS.reset(context_handle)

    assert effects == [{"method": "submit_post_tool_activity", "fields": {"event": "PostToolUse"}}]
    assert written == []


def test_direct_evidence_is_sent_to_the_native_writer() -> None:
    written: list[str] = []

    def write(*, event: str) -> None:
        written.append(event)
        raise RuntimeError("The writer refused the evidence")

    dispatch_hook_evidence("submit_post_tool_activity", {"event": "PostToolUse"}, write)
    assert written == ["PostToolUse"]


def test_fallback_only_looks_up_the_requested_native_method(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    written: list[str] = []

    class Writer:
        def submit_post_tool_activity(self, *, event: str) -> None:
            written.append(event)

        def __getattr__(self, name: str) -> None:
            raise AssertionError(name)

    monkeypatch.setattr(resident_evidence_dispatch, "_dispatched_writer", lambda _home: Writer())
    for method in ("stop", "submit_post_tool_activity"):
        resident_evidence_dispatch.submit_dispatched_evidence(
            tmp_path, {"method": method, "fields": {"event": "PostToolUseFailure"}}
        )
    assert written == ["PostToolUseFailure"]
