"""The installed Desktop bootstrap check compares a deadline with its budget."""

from __future__ import annotations

import math

import pytest

from codex_plugin_scanner.guard.cli import desktop_bootstrap_native as native
from scripts.ci.check_installed_desktop_bootstrap_projection import _within_budget

# Uptime at which adding and subtracting the budget rounds up, on a 1/64 s clock.
_ROUNDS_UP_AT = 0.109375


def test_an_unticked_clock_stays_within_the_budget() -> None:
    deadline = _ROUNDS_UP_AT + native._BUDGET
    assert deadline - _ROUNDS_UP_AT > native._BUDGET
    assert _within_budget(_ROUNDS_UP_AT, deadline)


@pytest.mark.parametrize("remaining", [0.0, -0.001, native._BUDGET + 0.001])
def test_a_spent_or_longer_deadline_is_refused(remaining: float) -> None:
    assert not _within_budget(_ROUNDS_UP_AT, _ROUNDS_UP_AT + remaining)


def test_a_deadline_one_ulp_past_the_budget_is_refused() -> None:
    deadline = _ROUNDS_UP_AT + native._BUDGET
    assert not _within_budget(_ROUNDS_UP_AT, math.nextafter(deadline, math.inf))
