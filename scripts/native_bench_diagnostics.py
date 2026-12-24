"""Aggregate diagnostics from already-measured alternating browser/MCP pairs.

These numbers are not gates. They describe whether higher latencies line up in
the same sample pairs or with one of the two execution orders. Correlation does
not identify a cause. Only aggregate synthetic timing data is returned.
"""

from __future__ import annotations

from collections.abc import Callable

Summary = Callable[[list[float]], dict[str, float]]
Percentile = Callable[[list[float], float], float]


def _order_summary(browser_ms: list[float], mcp_ms: list[float], summarize: Summary) -> dict[str, object]:
    if not browser_ms:
        return {"pair_count": 0}
    return {
        "pair_count": len(browser_ms),
        "browser_ms": summarize(browser_ms),
        "plain_mcp_ms": summarize(mcp_ms),
        "paired_delta_ms": summarize([browser - mcp for browser, mcp in zip(browser_ms, mcp_ms, strict=True)]),
    }


def browser_pair_diagnostics(
    browser_ms: list[float],
    mcp_ms: list[float],
    summarize: Summary,
    percentile: Percentile,
) -> dict[str, object]:
    """Describe paired samples after timing, without changing either p95 gate.

    Pair index zero starts with the browser; odd indices start with plain MCP.
    The upper-tail counts include ties at the unrounded p95 in each series.
    The signed per-pair delta is diagnostic, not the difference of series p95s
    used by the gate.
    """
    if not browser_ms or len(browser_ms) != len(mcp_ms):
        return {"status": "unavailable", "pair_count": 0}
    browser_tail_threshold = percentile(browser_ms, 0.95)
    mcp_tail_threshold = percentile(mcp_ms, 0.95)
    browser_tail = {index for index, value in enumerate(browser_ms) if value >= browser_tail_threshold}
    mcp_tail = {index for index, value in enumerate(mcp_ms) if value >= mcp_tail_threshold}
    return {
        "status": "available",
        "pair_count": len(browser_ms),
        "paired_delta_ms": summarize([browser - mcp for browser, mcp in zip(browser_ms, mcp_ms, strict=True)]),
        "browser_first": _order_summary(browser_ms[::2], mcp_ms[::2], summarize),
        "plain_mcp_first": _order_summary(browser_ms[1::2], mcp_ms[1::2], summarize),
        "at_or_above_p95": {
            "browser_count": len(browser_tail),
            "plain_mcp_count": len(mcp_tail),
            "both_count": len(browser_tail & mcp_tail),
        },
    }
