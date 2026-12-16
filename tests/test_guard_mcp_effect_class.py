"""The effect class the resident names for a remote MCP call is carried as a label (GSB-T105)."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard.native_mcp_tool_policy import (
    NativeMcpToolPolicyError,
    _validated_decision,  # pyright: ignore[reportPrivateUsage]
)
from tests.test_guard_mcp_connector_setup import _wire


@pytest.mark.parametrize("effect_class", ["mcp.tool.read", "mcp.tool.held", "unknown"])
def test_a_decision_may_name_its_effect_class(effect_class: str) -> None:
    decision = _validated_decision(_wire(effect_class=effect_class))
    assert decision["effect_class"] == effect_class
    assert decision["action"] == "review"


def test_a_decision_without_a_class_is_unchanged() -> None:
    assert "effect_class" not in _validated_decision(_wire())


@pytest.mark.parametrize("effect_class", [None, 1, "", "MCP.tool.read", "mcp", "mcp tool", "a.b.c.d.e", "x" * 200])
def test_a_malformed_effect_class_fails_the_decision_closed(effect_class: object) -> None:
    with pytest.raises(NativeMcpToolPolicyError):
        _validated_decision(_wire(effect_class=effect_class))
