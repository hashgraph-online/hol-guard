"""Two-sided Hoeffding intervals conditional on the observed denominators per case."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from math import fsum, log, sqrt

CONFIDENCE_LEVEL = 0.95
PRECISION_TARGET = 0.05


def _interval(estimate: float, case_widths: Iterable[float], minimum: float) -> list[float]:
    # One independent bounded contribution per scenario. Runs and arms within it can covary.
    squared_widths = fsum(width * width for width in case_widths)
    radius = sqrt(log(2 / (1 - CONFIDENCE_LEVEL)) * squared_widths / 2)
    return [max(minimum, estimate - radius), min(1.0, estimate + radius)]


def rate_uncertainty(rate: float | None, denominators: Mapping[str, int]) -> dict[str, int | bool | list[float] | None]:
    total = sum(denominators.values())
    interval = None
    meets_target = False
    if rate is not None and total:
        interval = _interval(rate, (count / total for count in denominators.values()), 0.0)
        meets_target = interval[0] >= rate - PRECISION_TARGET and interval[1] <= rate + PRECISION_TARGET
    return {
        "contributing_cases": sum(count > 0 for count in denominators.values()),
        "ci95": interval,
        "meets_precision_target": meets_target,
    }


def paired_interval(
    difference: float | None, stock_counts: Mapping[str, int], guard_counts: Mapping[str, int]
) -> list[float] | None:
    stock_total, guard_total = sum(stock_counts.values()), sum(guard_counts.values())
    if difference is None or not stock_total or not guard_total:
        return None
    # Each case's Guard-minus-stock contribution ranges from -stock weight to +Guard weight.
    widths = (
        stock_counts.get(case, 0) / stock_total + guard_counts.get(case, 0) / guard_total
        for case in stock_counts.keys() | guard_counts.keys()
    )
    return _interval(difference, widths, -1.0)
