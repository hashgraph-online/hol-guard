"""Which backend each qualification round runs on, and when it moves.

A run starts on its primary lane. It moves once, to the open-weight fallback,
when the lane check before setup fails or a whole round is lost to the
provider. Model choice changes no oracle, so a round on the fallback qualifies
exactly as a Luna round does; the record names the backend of every round.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import lane_preflight
from .luna_route import BACKENDS, EFFORTS, parse_backend

FALLBACK_ROUTE = "mistral/devstral-latest"


def provider_lost(failed: list[dict[str, Any]]) -> bool:
    """A round the provider lost: inference errors are at least half of what failed.

    Only this case moves a run to the fallback backend. A round lost to the model
    declining or to a host tool is no evidence that another backend would do better.
    """
    lost = sum(1 for entry in failed if entry.get("outcome") == "inference-error")
    return bool(failed) and lost * 2 >= len(failed)


def route_name(native_route: str | None) -> str:
    """The provider/model a round ran on, with the Luna default spelled out."""
    return "/".join(lane_preflight.backend_for(native_route))


def route_effort(native_route: str | None, effort: str) -> str:
    """The requested effort when the backend accepts it, otherwise its only level."""
    allowed = BACKENDS[parse_backend(native_route)] if native_route else EFFORTS
    return effort if effort in allowed else allowed[0]


class Route:
    """The backend the next round runs on, its effort and the unused fallback."""

    def __init__(self, native_route: str | None, effort: str, fallback: str | None) -> None:
        if native_route and effort not in BACKENDS[parse_backend(native_route)]:
            raise ValueError("unsupported effort for --native-route")
        if fallback == "none":
            fallback = None
        if fallback is not None:
            parse_backend(fallback)
            if route_name(fallback) == route_name(native_route):
                fallback = None
        self.native_route = native_route
        self.effort = effort
        self.fallback = fallback
        self.swaps: list[dict[str, Any]] = []

    @property
    def name(self) -> str:
        return route_name(self.native_route)

    def _check(self, sdk_root: Path, native_route: str | None, effort: str) -> dict[str, Any]:
        return lane_preflight.check_lane(sdk_root, effort=effort, backend=lane_preflight.backend_for(native_route))

    def _swap(self, before_attempt: int, reason: str) -> None:
        assert self.fallback is not None
        self.swaps.append({"before_attempt": before_attempt, "from": self.name, "to": self.fallback, "reason": reason})
        self.native_route, self.effort = self.fallback, route_effort(self.fallback, self.effort)
        self.fallback = None

    def first_lane(self, sdk_root: Path, progress: Callable[[str], None]) -> dict[str, Any]:
        """Check the primary lane; on failure check and move to the fallback.

        When both are down the error names both, so the primary failure that
        triggered the move is not lost behind the fallback's.
        """
        try:
            return self._check(sdk_root, self.native_route, self.effort)
        except RuntimeError as primary:
            if self.fallback is None:
                raise
            progress(f"lane {self.name} down; trying {self.fallback}")
            try:
                lane = self._check(sdk_root, self.fallback, route_effort(self.fallback, self.effort))
            except RuntimeError as fallback:
                raise RuntimeError(
                    f"primary lane {self.name} failed: {primary}; fallback lane {self.fallback} failed: {fallback}"
                ) from fallback
            self._swap(1, str(primary)[:500])
            return lane

    def during_round(self, swap: dict[str, Any] | None, attempt: int) -> None:
        """Keep later rounds on the fallback the run itself already moved to."""
        if self.fallback is None or not swap or "error" in swap or swap.get("to") != route_name(self.fallback):
            return
        self._swap(attempt, "moved during the round: " + str(swap.get("reason", ""))[:400])

    def after_round(
        self, failed: list[dict[str, Any]], attempt: int, sdk_root: Path, progress: Callable[[str], None]
    ) -> None:
        """Move the next round to the fallback when the provider lost this one."""
        if self.fallback is None or not provider_lost(failed):
            return
        try:
            self._check(sdk_root, self.fallback, route_effort(self.fallback, self.effort))
        except RuntimeError as exc:
            progress(f"fallback {self.fallback} not answering; staying on {self.name}: {exc}")
            return
        progress(f"attempt {attempt} lost to the provider; attempt {attempt + 1} runs on {self.fallback}")
        self._swap(attempt + 1, "inference errors were at least half of the failed cases")
