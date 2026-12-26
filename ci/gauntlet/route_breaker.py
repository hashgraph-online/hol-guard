"""Move the rest of a run to the open-weight fallback when the provider is failing it.

A qualification round runs every catalog case. When the primary provider fails
most of its rounds, each case still spends its full budget and retries before
giving up, so a dead or flaky provider turns one round into many hours. The
breaker watches the outcome of every case attempt as it lands and, once most of
the recent ones are inference errors, starts the fallback route and hands it to
every case spawned after that point, retries included. Cases already running
finish on the route they started with.

Model choice changes no oracle: a case passes on the fallback exactly as it does
on the primary, and the run record names the switch.
"""

from __future__ import annotations

import json
import threading
from collections import deque
from collections.abc import Callable
from typing import Any

WINDOW = 16
"""Recent attempts the breaker judges; small enough to react within one batch of jobs."""

THRESHOLD = 0.5
"""Share of inference errors in the window that must be exceeded to move the run to the fallback."""


class RouteBreaker:
    """The provider every newly spawned case uses, and the one-way switch to the fallback."""

    def __init__(
        self,
        provider: dict[str, Any],
        *,
        health: Callable[[], str | None] | None,
        start_fallback: Callable[[], tuple[dict[str, Any], Callable[[], str | None] | None]] | None,
        fallback_name: str | None = None,
        window: int = WINDOW,
        threshold: float = THRESHOLD,
    ) -> None:
        if window < 1 or not 0 < threshold <= 1:
            raise ValueError("breaker window must be positive and its threshold in (0, 1]")
        self.provider = provider
        self._health = health
        self._start = start_fallback
        self._fallback_name = fallback_name
        self._window = window
        self._threshold = threshold
        self._recent: deque[bool] = deque(maxlen=window)
        self._seen = 0
        self._lock = threading.Lock()
        self.swap: dict[str, Any] | None = None

    def observe(self, result: Any) -> None:
        """Count one finished case attempt; switch once the window is mostly inference errors."""
        outcome = _outcome(result)
        with self._lock:
            self._seen += 1
            if self._start is None:
                return
            self._recent.append(outcome == "inference-error")
            lost = sum(self._recent)
            if len(self._recent) < self._window or lost <= self._threshold * self._window:
                return
            self._switch(f"{lost} of the last {self._window} case attempts were inference errors")

    def health(self) -> str | None:
        """The current route's failure, after first trying to move off a dead primary."""
        failure = self._health() if self._health is not None else None
        if failure is None:
            return None
        with self._lock:
            if self._start is None:
                return failure
            self._switch(f"primary route stopped: {failure}"[:500])
            if self.swap is not None and "error" not in self.swap:
                return None
        return failure

    def _switch(self, reason: str) -> None:
        start, self._start = self._start, None
        assert start is not None
        record: dict[str, Any] = {"to": self._fallback_name, "after_attempts": self._seen, "reason": reason}
        try:
            self.provider, self._health = start()
        except (RuntimeError, OSError, ValueError) as exc:
            record["error"] = str(exc)[:500]
        self.swap = record
        print(json.dumps({"route_swap": record}), flush=True)


def _outcome(result: Any) -> str | None:
    if isinstance(result, dict):
        assessment = result.get("assessment")
        if isinstance(assessment, dict):
            value = assessment.get("outcome")
            return value if isinstance(value, str) else None
    return None
