"""The browser measurement repeats after a runner stall, and still fails a slower browser path."""

from __future__ import annotations

from scripts.native_bench_rounds import BROWSER_ROUNDS, Series, browser_rounds, percentile
from scripts.native_slo_contract import MAX_BROWSER_ADDED_P95_MS, browser_decision_gate

PLAIN = [2.0] * 100
STEADY = ([3.5] * 100, PLAIN)
STALLED = ([3.5] * 90 + [40.0] * 10, PLAIN)


def _run(*rounds: Series) -> tuple[Series, list[float], int]:
    pending = list(rounds)
    browser, plain, missed = browser_rounds(lambda: pending.pop(0))
    return (browser, plain), missed, len(rounds) - len(pending)


def _passes(series: Series) -> bool:
    browser, plain = series
    return browser_decision_gate(browser_p95_ms=percentile(browser, 0.95), mcp_p95_ms=percentile(plain, 0.95))


def test_a_round_within_the_limit_is_measured_once() -> None:
    assert _run(STEADY, STEADY) == (STEADY, [], 1)


def test_a_stalled_round_is_measured_again_and_kept_in_the_evidence() -> None:
    assert _run(STALLED, STEADY, STEADY) == (STEADY, [38.0], 2)


def test_a_slower_browser_path_misses_every_round_and_fails() -> None:
    slower = ([2.0 + MAX_BROWSER_ADDED_P95_MS + 0.1] * 100, PLAIN)
    series, missed, measured = _run(*[slower] * (BROWSER_ROUNDS + 1))
    assert not _passes(series)
    assert missed == [5.1] * (BROWSER_ROUNDS - 1)
    assert measured == BROWSER_ROUNDS


def test_the_limit_is_the_same_for_every_round() -> None:
    at_limit = ([2.0 + MAX_BROWSER_ADDED_P95_MS] * 100, PLAIN)
    assert _run(at_limit, STEADY) == (at_limit, [], 1)
