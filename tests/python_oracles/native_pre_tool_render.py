"""Exercise the Rust verdict-rendering protocol directly in contract tests."""

from collections.abc import Mapping

from codex_plugin_scanner.guard.native_hook_render import _render_payload


def render_pre_tool(harness: str, verdict: Mapping[str, object]) -> dict[str, object]:
    payload = _render_payload({"kind": "pre_tool", "harness": harness, "verdict": dict(verdict)}, None, None)
    response = payload.get("response") if payload is not None else None
    assert isinstance(response, dict), "Rust did not render the PreToolUse verdict"
    return response
