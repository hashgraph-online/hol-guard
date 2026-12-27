"""Optional display-plan offers piggybacking on existing inspection replies.

The request and reply are opaque, bounded ASCII JSON strings. No process,
daemon, credential, identity lookup, or transport is acquired here.
"""

from __future__ import annotations

import json
import math
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rich.console import Console

DISPLAY_OFFER_FIELD = "_inspection_display_offer"
DISPLAY_PLAN_FIELD = "_inspection_display_plan"
DISPLAY_FEATURE = "native-command-inspection-display-v1"
_SCHEMA = "guard.command-inspection-presentation.v1"
_MAX_OFFER = 2048
_MAX_PLAN = 8192


@dataclass
class InspectionPresentation:
    mode: str
    _nonce: str | None = field(default=None, init=False)
    _deadline: float = field(default=0.0, init=False)
    _response: bytes | None = field(default=None, init=False)

    def clear(self) -> None:
        self._nonce = None
        self._response = None
        self._deadline = 0.0

    def _new_offer(self, duration: float) -> str | None:
        self.clear()
        if self.mode not in ("test", "explain") or not math.isfinite(duration) or duration <= 0:
            return None
        try:
            nonce = secrets.token_hex(16)
        except (OSError, ValueError):
            return None
        self._nonce = nonce
        self._deadline = time.monotonic() + duration
        return nonce

    def _attach(self, request: dict[str, object], facts: dict[str, object]) -> dict[str, object]:
        wire = json.dumps(facts, ensure_ascii=True, separators=(",", ":"))
        if len(wire) > _MAX_OFFER or time.monotonic() >= self._deadline:
            self.clear()
            return request
        return {**request, DISPLAY_OFFER_FIELD: wire}

    def inspect_offer(self, request: dict[str, object], duration: float) -> dict[str, object]:
        # The daemon has a 64 KiB body cap. Do not make a previously accepted
        # request fail at the boundary by appending an optional display offer.
        self.clear()
        try:
            if len(json.dumps(request, ensure_ascii=True).encode("ascii")) > 60 * 1024:
                return request
        except (ValueError, TypeError, RecursionError):
            return request
        nonce = self._new_offer(duration)
        if nonce is None:
            return request
        return self._attach(request, {"schema": _SCHEMA, "nonce": nonce, "mode": self.mode})

    def reach_offer(
        self,
        request: dict[str, object],
        payload: dict[str, object],
        duration: float,
    ) -> dict[str, object]:
        # A new nonce for this already-required second operation, never carry
        # the inspection response over a reach call.
        nonce = self._new_offer(duration)
        if nonce is None:
            return request
        try:
            from .render_command_inspection_plan import request as plan_request
            from .render_command_inspection_plan import slots

            facts = plan_request(slots(payload), nonce)
            return self._attach(request, facts)
        except (OSError, ValueError, TypeError, AttributeError, RecursionError, ImportError):
            self.clear()
            return request

    def take(self, response: dict[str, object]) -> None:
        # Remove the private transport field before any legacy/public payload
        # or rendering sanitation sees it, even when it is malformed or stale.
        raw = strip_display_fields(response)
        self._response = None
        if (
            self._nonce is not None
            and time.monotonic() < self._deadline
            and type(raw) is str
            and raw.isascii()
            and len(raw) <= _MAX_PLAN
        ):
            self._response = raw.encode("ascii")

    def attachment(self) -> tuple[str, bytes, float] | None:
        if self._nonce is not None and self._response is not None and time.monotonic() < self._deadline:
            return self._nonce, self._response, self._deadline
        return None


def strip_display_fields(response: dict[str, object]) -> object:
    """Remove reserved private transport fields, regardless of opt-in."""
    response.pop(DISPLAY_OFFER_FIELD, None)
    return response.pop(DISPLAY_PLAN_FIELD, None)


def display_output(
    payload: dict[str, object],
    presentation: InspectionPresentation | None,
) -> tuple[
    dict[str, object],
    Callable[[dict[str, object]], str] | None,
    Callable[[Console, dict[str, object]], None] | None,
]:
    """Keep optional renderer binding local, outside the generic output module."""
    if DISPLAY_PLAN_FIELD in payload or DISPLAY_OFFER_FIELD in payload:
        payload = dict(payload)
        strip_display_fields(payload)
    attachment = presentation.attachment() if presentation is not None else None
    if attachment is not None:
        try:
            from . import render_command_inspection_plan as renderer
        except ImportError:
            pass
        else:
            return (
                payload,
                lambda data: renderer.plain_text_or_legacy(data, *attachment),
                lambda console, data: renderer.rich_text_or_legacy(console, data, *attachment),
            )
    return payload, None, None
