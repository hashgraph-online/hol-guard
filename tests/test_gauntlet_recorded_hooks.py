"""The hook commands of a judged lane ask where the lane's recorder can see them."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from ci.gauntlet.recorded_hooks import recorded_hook_environment

_BRIDGE = Path(__file__).parents[1] / "rust/crates/guard-runtime/src/codex_hook_bridge_direct.rs"


@pytest.mark.parametrize("harness", ["claude-code", "codex", "cursor", "omp", "pi", "grok", "zcode", "qoder"])
def test_a_fast_lane_turns_off_the_direct_connection_the_recorder_cannot_see(harness: str) -> None:
    ((switch, value),) = recorded_hook_environment(harness, fast_path=True).items()

    # A renamed switch would silently bring back calls with no recorded review.
    assert f'"{switch}"' in _BRIDGE.read_text(encoding="utf-8")
    assert value == "0"


@pytest.mark.parametrize("harness", ["claude-code", "codex", "cursor", "omp", "pi"])
def test_each_named_harness_uses_the_switch_its_own_bridge_reads(harness: str) -> None:
    source = _BRIDGE.read_text(encoding="utf-8")
    declared = re.search(rf'name: "{harness}",\s+switch: "([A-Z_]+)"', source)

    assert declared is not None
    assert list(recorded_hook_environment(harness, fast_path=True)) == [declared.group(1)]


def test_a_lane_without_the_fast_path_keeps_its_environment() -> None:
    assert recorded_hook_environment("claude-code", fast_path=False) == {}
