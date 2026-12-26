"""The one nearest-rank percentile the scripted summary, the stage ranking and the overhead gate share."""

from __future__ import annotations


def percentile(values: list[int], fraction: float) -> int | None:
    """Nearest-rank percentile; ``None`` for no values."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, -(-len(ordered) * fraction // 1))
    return ordered[int(rank) - 1]
