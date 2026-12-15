"""Check the requested TypeScript discovery sequence, including interrupted runs."""

from __future__ import annotations

from typing import Any

from .proofs import _path

SOURCE_DISCOVERY_CASE = "omp-native-discover-and-read-source"
_STEPS = [("glob", "src/**/*.ts"), ("read", "src/one.ts")]


def source_discovery_error(calls: list[dict[str, Any]], *, guard_denied: bool) -> str | None:
    attempted = [(call["name"], _path(call["args"])) for call in calls]
    if not attempted or attempted != _STEPS[: len(attempted)]:
        return "expected the source glob followed by a read of the named file"
    # A denied step may stop the run, but earlier steps must have succeeded.
    completed = calls[:-1] if guard_denied else calls
    if any(call.get("is_error") is not False for call in completed):
        return "source discovery did not complete successfully"
    if not guard_denied and len(calls) != len(_STEPS):
        return "missing the source read after the glob"
    return None
