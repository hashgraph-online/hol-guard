"""``hol-guard plugin stats``: a listing owner's own numbers from HOL.

The command reads a stats key from ``HOL_API_KEY`` (create one in the HOL
plugin workspace; it can only read listings its account owns) and prints
the listing's views for the last 28 days and the last complete week of
attested installs. HOL withholds any install count under its minimum, so
the command never prints one.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from typing import cast

from ...version import __version__
from ..mdm.network import ManagedNetworkError, managed_urlopen
from ..mdm.runtime_request import RequestWithFeatures, runtime_answer

STATS_URL = "https://hol.org/api/v1/guard/plugins/{slug}/stats"
KEY_ENV = "HOL_API_KEY"
KEYS_URL = "https://hol.org/guard/plugins"
_STATS_LIMIT_BYTES = 64 * 1024
_STATS_TIMEOUT_SECONDS = 20.0
_NATIVE_FEATURE = "native-plugin-stats-report-v1"
_NATIVE_COMMAND = "plugin-stats-report"
_NATIVE_SCHEMA = "guard.plugin-stats-report.v1"
_NATIVE_LIMIT = 2 * 1024 * 1024
_NATIVE_UNAVAILABLE = "Guard's native runtime could not prepare the listing stats report."


class PluginStatsError(RuntimeError):
    """The stats could not be read."""


def read_key(environ: Mapping[str, str] | None = None) -> str:
    key = (environ if environ is not None else os.environ).get(KEY_ENV, "").strip()
    if not key:
        raise PluginStatsError(f"Set {KEY_ENV} to a stats key. Create one under Stats in your terminal at {KEYS_URL}")
    return key


def _exchange(url: str, key: str) -> bytes | int | None:
    """Use the existing managed HTTP policy and keep the key in this process."""
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"hol-guard/{__version__}",
            "Accept": "application/json",
            "Authorization": f"Bearer {key}",
        },
    )
    try:
        with managed_urlopen(request, timeout=_STATS_TIMEOUT_SECONDS) as response:
            return response.read(_STATS_LIMIT_BYTES + 1)
    except urllib.error.HTTPError as error:
        return error.code
    except (ManagedNetworkError, urllib.error.URLError, OSError):
        return None


def _legacy_parse(slug: str, reply: bytes | int | None) -> dict[str, object]:
    if isinstance(reply, int):
        if reply == 401:
            raise PluginStatsError(
                f"HOL did not accept the key in {KEY_ENV}. It may have been revoked. "
                + f"Create a new one under Stats in your terminal at {KEYS_URL}"
            )
        if reply == 403:
            raise PluginStatsError(f"The key's account does not own {slug} on HOL.")
        if reply == 400:
            raise PluginStatsError("Use a HOL listing slug such as owner/plugin.")
        raise PluginStatsError(f"HOL could not answer right now (HTTP {reply}). Try again shortly.")
    if reply is None:
        raise PluginStatsError("The stats could not be downloaded from HOL.")
    if len(reply) > _STATS_LIMIT_BYTES:
        raise PluginStatsError("The stats from HOL were larger than expected.")
    try:
        stats = cast("object", json.loads(reply))
    except (ValueError, RecursionError) as error:
        raise PluginStatsError("The stats from HOL were not valid JSON.") from error
    if isinstance(stats, dict):
        result = cast("dict[str, object]", stats)
        if result.get("apiVersion") == "v1":
            return result
    raise PluginStatsError("The stats from HOL were not in the expected shape. Run: hol-guard update")


def _url(slug: str) -> str:
    return STATS_URL.format(slug=urllib.parse.quote(slug, safe=""))


def fetch_stats(slug: str, key: str) -> dict[str, object]:
    """Compatibility entry point for a launcher paired with an older runtime."""
    return _legacy_parse(slug, _exchange(_url(slug), key))


def _native_answer(request: Mapping[str, object] | RequestWithFeatures) -> dict[str, object] | None:
    return runtime_answer(
        "plugin-kit-v1",
        _NATIVE_COMMAND,
        request,
        output_limit=_NATIVE_LIMIT,
        timeout_seconds=5.0,
    )


def _native_check(answer: dict[str, object] | None) -> dict[str, object]:
    if answer is None or answer.get("schema") != _NATIVE_SCHEMA:
        raise PluginStatsError(_NATIVE_UNAVAILABLE)
    if answer.get("result") == "error" and set(answer) == {"schema", "result", "message"}:
        message = answer.get("message")
        if isinstance(message, str) and message:
            raise PluginStatsError(message)
    return answer


def _legacy_render(result: Mapping[str, object], *, as_json: bool, emit: Callable[[str], None]) -> None:
    try:
        if as_json:
            emit(json.dumps(result, indent=2, sort_keys=True) + "\n")
        else:
            # Preserve the old report without retaining all repeated lines.
            for line in _iter_stats_lines(result):
                emit(line + "\n")
    except RecursionError as error:
        raise PluginStatsError("The stats from HOL were not valid JSON.") from error


def stats_report(slug: str, *, as_json: bool, emit: Callable[[str], None]) -> None:
    """Use the selected native report while keeping credential-bearing I/O here."""
    # An empty key must make no HTTP request, even with an incompatible runtime.
    key = os.environ.get(KEY_ENV, "").strip()
    selected = False

    def prepare(features: tuple[str, ...]) -> Mapping[str, object] | None:
        nonlocal selected
        selected = _NATIVE_FEATURE in features
        if not selected:
            return None
        return {"schema": _NATIVE_SCHEMA, "action": {"kind": "prepare", "slug": slug, "has_key": bool(key)}}

    prepared = _native_answer(RequestWithFeatures(prepare))
    if not selected:
        _legacy_render(fetch_stats(slug, read_key()), as_json=as_json, emit=emit)
        return
    request = _native_check(prepared)
    # Verify the exact first-party destination and existing I/O limits before
    # attaching a credential. Native output cannot redirect a managed request.
    fixed_url = _url(slug)
    if not key or request != {
        "schema": _NATIVE_SCHEMA,
        "result": "request",
        "url": fixed_url,
        "max_bytes": _STATS_LIMIT_BYTES,
        "timeout_seconds": _STATS_TIMEOUT_SECONDS,
    }:
        raise PluginStatsError(_NATIVE_UNAVAILABLE)

    reply = _exchange(fixed_url, key)
    outcome: dict[str, object]
    if isinstance(reply, bytes):
        outcome = {"kind": "body", "hex": reply.hex()}
    elif isinstance(reply, int):
        outcome = {"kind": "refused", "status": reply}
    else:
        outcome = {"kind": "unavailable"}
    answer = _native_check(
        _native_answer(
            {
                "schema": _NATIVE_SCHEMA,
                "action": {"kind": "report", "slug": slug, "json": as_json, "reply": outcome},
            }
        )
    )
    if set(answer) == {"schema", "result"} and answer.get("result") in ("output_limit", "python_compatibility"):
        # Reuse the received bytes only for explicit wire or Python-format
        # compatibility limits, never for an unknown runtime failure.
        _legacy_render(_legacy_parse(slug, reply), as_json=as_json, emit=emit)
        return
    body = answer.get("body")
    if (
        answer.get("result") == "report"
        and set(answer) == {"schema", "result", "body"}
        and isinstance(body, str)
        and body.endswith("\n")
    ):
        emit(body)
        return
    raise PluginStatsError(_NATIVE_UNAVAILABLE)


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _count(value: object) -> str:
    return f"{value:,}" if _is_count(value) else "not measured"


def _install_count(value: object, minimum: object) -> str:
    # HOL sends null for an install count it withholds under its minimum.
    return f"{value:,}" if _is_count(value) else f"under {minimum}"


def _legacy_mapping(value: object) -> Mapping[str, object] | None:
    return cast("Mapping[str, object]", value) if isinstance(value, Mapping) else None


def render_stats(stats: Mapping[str, object]) -> list[str]:
    return list(_iter_stats_lines(stats))


def _iter_stats_lines(stats: Mapping[str, object]) -> Iterator[str]:
    listing = _legacy_mapping(stats.get("listing")) or {}
    window = _legacy_mapping(listing.get("window")) or {}
    start = str(window.get("from") or "")[:10]
    end = str(window.get("to") or "")[:10]
    yield f"{stats.get('plugin')}"
    yield ""
    yield f"Listing, last {window.get('days', 28)} days ({start} to {end} UTC)"
    if listing.get("measured"):
        yield f"  views            {_count(listing.get('views'))}"
        yield f"  unique visitors  {_count(listing.get('uniqueVisitors'))}"
        yield f"  install clicks   {_count(listing.get('installClicks'))}"
    else:
        yield "  not measured yet"
    installs = _legacy_mapping(stats.get("attestedInstalls"))
    yield ""
    if installs is None:
        yield "Attested installs: none reported yet"
        return
    minimum = str(installs.get("minMachines"))
    yield f"Attested installs, week {installs.get('week')} (counts under {minimum} machines are withheld)"
    yield f"  machines         {_install_count(installs.get('machines'), minimum)}"
    if "viaGuard" in installs:
        yield f"  via hol-guard    {_install_count(installs.get('viaGuard'), minimum)}"
    by_runtime = installs.get("byRuntime")
    for entry in cast("list[object]", by_runtime) if isinstance(by_runtime, list) else []:
        cell = _legacy_mapping(entry)
        if cell is not None:
            yield f"  {cell.get('runtime')!s:<16} {_install_count(cell.get('machines'), minimum)}"
