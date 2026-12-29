"""A held browser click takes the hook it came from to the saved-decision lookup."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_hook_render
from codex_plugin_scanner.guard.native_hook_render import native_saved_decision_response
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_native_review_exact_action_always import _ARTIFACT_ID, _HARNESS, _verdict


@pytest.mark.parametrize(
    ("reason_code", "minimum_action", "carried"),
    [
        ("native_mcp_tool_review", "review", True),
        ("native_browser_reapproval_required", "require-reapproval", True),
        ("native_command_review_required", "review", False),
    ],
)
def test_a_browser_review_carries_the_hook_to_the_saved_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason_code: str, minimum_action: str, carried: bool
) -> None:
    """Rust can answer a browser click from a site grant or Guard's relay only when it sees the hook."""
    sent: list[dict[str, object]] = []

    def render(_kind: str, _harness: str, inputs: dict[str, object], **_kwargs: object) -> None:
        sent.append(dict(inputs))

    monkeypatch.setattr(native_hook_render, "native_render_cli", render)
    result, _receipt = _verdict(
        reason_code=reason_code, minimum_action=minimum_action, action={"action_type": "mcp_tool"}
    )
    payload = {
        "tool_name": "mcp__playwright__browser_click",
        "tool_input": {"element": "Next page", "ref": "e4"},
    }
    native_saved_decision_response(
        GuardStore(tmp_path / "guard-home"),
        harness=_HARNESS,
        token="a" * 64,
        artifact_id=_ARTIFACT_ID,
        native_result=result,
        workspace=tmp_path,
        payload=payload,
        home_dir=tmp_path / "home",
    )
    assert sent
    assert (sent[0].get("payload") == payload) is carried
    assert (sent[0].get("review") == result) is carried
    assert ("home_dir" in sent[0]) is carried
