"""Short-TTL single-flight cache for `/v1/runtime` health verification probes."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TypeVar

LIVE_HOOK_VERIFICATION_CACHE_TTL_SECONDS = 15.0
_MAX_CACHE_ENTRIES = 32
_V = TypeVar("_V")


@dataclass
class _InFlightHookProbe:
    event: threading.Event = field(default_factory=threading.Event)
    result: dict[str, bool] | None = None


_LOCK = threading.Lock()
_HOOK_CACHE: dict[tuple[str, str], tuple[float, dict[str, bool]]] = {}
_HOOK_INFLIGHT: dict[tuple[str, str], _InFlightHookProbe] = {}
_CANONICAL_CACHE: dict[tuple[str, str], tuple[float, list[dict[str, object]]]] = {}


def clear_runtime_health_probe_caches() -> None:
    with _LOCK:
        _HOOK_CACHE.clear()
        _HOOK_INFLIGHT.clear()
        _CANONICAL_CACHE.clear()


def installs_cache_signature(installs: Sequence[Mapping[str, object]]) -> str:
    return json.dumps(
        [
            (
                str(install.get("harness") or ""),
                install.get("active") is True,
                install.get("manifest"),
                install.get("workspace"),
            )
            for install in installs
        ],
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _prune_oldest(cache: dict[tuple[str, str], tuple[float, _V]]) -> None:
    if len(cache) > _MAX_CACHE_ENTRIES:
        oldest = min(cache, key=lambda key: cache[key][0])
        cache.pop(oldest, None)


def get_or_probe_live_hook_verification(
    guard_home: str,
    installs: Sequence[Mapping[str, object]],
    probe: Callable[[], dict[str, bool]],
    wait_timeout: float,
) -> dict[str, bool]:
    """Coalesce concurrent hook verifications and cache fully verified proofs."""
    if not installs:
        return {}
    active_harnesses = {
        str(install["harness"])
        for install in installs
        if isinstance(install.get("harness"), str) and install.get("active") is True
    }
    cache_key = (guard_home, installs_cache_signature(installs))
    now_mono = time.monotonic()
    with _LOCK:
        cached = _HOOK_CACHE.get(cache_key)
        if cached is not None and (now_mono - cached[0]) < LIVE_HOOK_VERIFICATION_CACHE_TTL_SECONDS:
            return dict(cached[1])
        inflight = _HOOK_INFLIGHT.get(cache_key)
        if inflight is None:
            inflight = _InFlightHookProbe()
            _HOOK_INFLIGHT[cache_key] = inflight
            leader = True
        else:
            leader = False

    if not leader:
        if inflight.event.wait(timeout=wait_timeout) and inflight.result is not None:
            return dict(inflight.result)
        return {}

    result: dict[str, bool] = {}
    try:
        result = probe()
    finally:
        with _LOCK:
            inflight.result = dict(result)
            all_active_verified = bool(result) and all(result.get(harness) is True for harness in active_harnesses)
            if all_active_verified and all(result.values()):
                _HOOK_CACHE[cache_key] = (time.monotonic(), dict(result))
                _prune_oldest(_HOOK_CACHE)
            _HOOK_INFLIGHT.pop(cache_key, None)
            inflight.event.set()
    return result


def get_or_probe_canonical_installs(
    guard_home: str,
    signature: str | None,
    probe: Callable[[], list[dict[str, object]]],
) -> list[dict[str, object]]:
    """Cache canonical install projections keyed by the store's current install rows."""
    if signature is None:
        return probe()
    cache_key = (guard_home, signature)
    with _LOCK:
        cached = _CANONICAL_CACHE.get(cache_key)
        if cached is not None and (time.monotonic() - cached[0]) < LIVE_HOOK_VERIFICATION_CACHE_TTL_SECONDS:
            return [dict(item) for item in cached[1]]
    result = probe()
    with _LOCK:
        _CANONICAL_CACHE[cache_key] = (time.monotonic(), [dict(item) for item in result])
        _prune_oldest(_CANONICAL_CACHE)
    return result
