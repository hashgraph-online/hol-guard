"""Evidence framing and direct native writer transport."""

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
