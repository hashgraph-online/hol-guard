"""Pure presentation parity; no command, daemon, or native process is launched."""
from __future__ import annotations

import copy
import io
import json

import pytest
from rich.console import Console

from codex_plugin_scanner.guard.cli import render_command_inspection as legacy
from codex_plugin_scanner.guard.cli import render_command_inspection_plan as native

_NONCE = "0123456789abcdef" * 2

_UNAVAILABLE = {
    "status": "native_unavailable",
    "minimum_action": "block",
    "command": "SYNTHETIC_PRIVATE_COMMAND [bold]é[/bold]",
    "classification": {"reason": "not evaluated", "recovery": "try [literal]"},
    "readiness": {"reason_code": "not_ready", "recovery_commands": ["inspect [dim]"]},
    "rules": [{"rule_id": "rule [literal]"}],
    "effect_reach": {"status": "unavailable"},
    "mode": "explain",
    "trace": [{"step": "check", "result": "not ready", "detail": "details"}],
}
_UNAVAILABLE_PLAN = {
    "result_label": "unavailable",
    "action_label": "unavailable",
    "border": "red",
    "summary": ["result", "action", "minimum", "rule", "policy"],
    "plain": ["result", "command", "action", "minimum", "rule", "reason", "policy", "recovery",
              "recovery_commands", "reach"],
    "panels": ["summary", "command", "reason", "recovery", "recovery_commands", "reach", "trace"],
    "reach": ["unavailable"],
}
_MATCHED = {
    "status": "matched",
    "minimum_action": "review",
    "command": "SYNTHETIC_PRIVATE_COMMAND",
    "classification": {"action_class": "custom class", "reason": "matched"},
    "extensions": [{"extension_id": "ext [bold]", "safer_alternatives": ["use [green] alternative"]}],
    "rules": [{"rule_id": "rule"}],
    "risk_classes": ["code"],
    "effect_reach": {
        "status": "ok",
        "classes": [{"class": "synthetic", "tier": "held"}],
        "per_request": True,
        "programs": [{"program": "z", "per_request": True}, {"program": "a", "per_request": True},
                     {"program": "a", "per_request": True}],
    },
}
_MATCHED_PLAN = {
    "result_label": "status",
    "action_label": "explicit",
    "border": "cyan",
    "summary": ["result", "action", "extension", "rule", "risk_classes", "policy"],
    "plain": ["result", "command", "action", "extension", "rule", "reason", "policy", "reach"],
    "panels": ["summary", "command", "reason", "alternatives", "reach"],
    "reach": ["classes", "unmodeled_named"],
}


def _response(payload: dict[str, object], plan: dict[str, object]) -> bytes:
    return json.dumps({**native.request(native.slots(payload), _NONCE), "plan": plan}).encode()


def _capture(render, payload, *, width, terminal):
    stream = io.StringIO()
    console = Console(file=stream, width=width, force_terminal=terminal, color_system="standard", soft_wrap=True)
    render(console, payload)
    return stream.getvalue()


@pytest.mark.parametrize("payload,plan", [(_UNAVAILABLE, _UNAVAILABLE_PLAN), (_MATCHED, _MATCHED_PLAN)])
@pytest.mark.parametrize("width", [52, 80, 140])
@pytest.mark.parametrize("terminal", [False, True])
def test_actual_rich_and_plain_match_legacy(payload, plan, width, terminal):
    encoded = _response(payload, plan)
    assert b"SYNTHETIC_PRIVATE" not in encoded
    assert native.plain_text_or_legacy(payload, _NONCE, encoded) == legacy.plain_text_command_inspection(payload)
    assert _capture(
        lambda console, value: native.rich_text_or_legacy(console, value, _NONCE, encoded),
        payload, width=width, terminal=terminal,
    ) == _capture(legacy.render_command_inspection, payload, width=width, terminal=terminal)


@pytest.mark.parametrize("kind", ["nonce", "echo_type", "unknown_row", "duplicate_row",
                                  "missing_minimum", "false_result", "false_reach", "duplicate_field",
                                  "invalid_utf8", "oversized", "old_runtime"])
def test_malformed_or_absent_plan_uses_exact_old_renderer_without_launch(kind):
    payload = _UNAVAILABLE
    reply = {**native.request(native.slots(payload), _NONCE), "plan": copy.deepcopy(_UNAVAILABLE_PLAN)}
    if kind == "nonce":
        reply["nonce"] = "f" * 32
    elif kind == "echo_type":
        reply["facts"]["minimum_block"] = 1
    elif kind == "unknown_row":
        reply["plan"]["plain"].append("bad")
    elif kind == "duplicate_row":
        reply["plan"]["plain"].append("result")
    elif kind == "missing_minimum":
        reply["plan"]["plain"].remove("minimum")
    elif kind == "false_result":
        reply["plan"]["result_label"] = "status"
    elif kind == "false_reach":
        reply["plan"]["reach"] = ["none"]
    encoded = json.dumps(reply).encode()
    if kind == "duplicate_field":
        encoded = encoded.replace(b'"schema":', b'"schema":"wrong","schema":', 1)
    elif kind == "invalid_utf8":
        encoded = b"\xff"
    elif kind == "oversized":
        encoded = b" " * 8193
    elif kind == "old_runtime":
        encoded = None
    if encoded is not None:
        assert native.decode_plan(native.slots(payload), _NONCE, encoded) is None
    assert native.plain_text_or_legacy(payload, _NONCE, encoded) == legacy.plain_text_command_inspection(payload)
    assert _capture(
        lambda console, value: native.rich_text_or_legacy(console, value, _NONCE, encoded),
        payload, width=80, terminal=False,
    ) == _capture(legacy.render_command_inspection, payload, width=80, terminal=False)


@pytest.mark.parametrize(
    "kind",
    ["extension_summary", "extension_plain", "rule_summary", "rule_plain", "risk_classes",
     "alternatives", "trace_omitted", "trace_injected", "wrong_review_border",
     "wrong_other_border", "reversed_summary", "reversed_plain", "reversed_panels",
     "reversed_reach", "moved_rule"],
)
def test_malformed_plan_cannot_hide_or_reorder_display_facts(kind):
    payload = copy.deepcopy(_MATCHED)
    expected = copy.deepcopy(_MATCHED_PLAN)
    if kind == "wrong_review_border":
        payload["status"] = "review"
        expected["border"] = "yellow"
    if kind == "trace_omitted":
        payload["mode"] = "explain"
        expected["panels"].append("trace")
    value = native.slots(payload)
    reply = {**native.request(value, _NONCE), "plan": expected}
    assert native.accept_plan(value, _NONCE, reply) is not None
    if kind in ("extension_summary", "extension_plain", "rule_summary", "rule_plain"):
        token, field = kind.split("_")
        expected[field].remove(token)
    elif kind == "risk_classes":
        expected["summary"].remove("risk_classes")
    elif kind == "alternatives":
        expected["panels"].remove("alternatives")
    elif kind == "trace_omitted":
        expected["panels"].remove("trace")
    elif kind == "trace_injected":
        expected["panels"].append("trace")
    elif kind == "wrong_review_border":
        expected["border"] = "cyan"
    elif kind == "wrong_other_border":
        expected["border"] = "yellow"
    elif kind == "moved_rule":
        expected["plain"].remove("rule")
        expected["plain"].append("rule")
    else:
        field = kind.removeprefix("reversed_")
        expected[field].reverse()
    encoded = json.dumps(reply).encode()
    assert native.decode_plan(value, _NONCE, encoded) is None
    assert native.plain_text_or_legacy(payload, _NONCE, encoded) == legacy.plain_text_command_inspection(payload)
    assert _capture(
        lambda console, item: native.rich_text_or_legacy(console, item, _NONCE, encoded),
        payload, width=80, terminal=False,
    ) == _capture(legacy.render_command_inspection, payload, width=80, terminal=False)
