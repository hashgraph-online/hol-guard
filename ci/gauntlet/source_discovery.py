"""Check the requested TypeScript discovery sequence, including interrupted runs."""

from __future__ import annotations

from typing import Any

from .proofs import _path

SOURCE_STEPS = {
    "omp-native-discover-and-read-source": [("glob", "src/**/*.ts"), ("read", "src/one.ts")],
    "omp-native-read-merge-conflicts": [("read", "src/one.ts:conflicts"), ("read", "src/one.ts:1-2")],
}


def source_discovery_error(scenario_id: str, calls: list[dict[str, Any]], *, guard_denied: bool) -> str | None:
    steps = SOURCE_STEPS[scenario_id]
    attempted = [(call["name"], _path(call["args"])) for call in calls]
    if not attempted or attempted != steps[: len(attempted)]:
        return "expected the specified source checks in order"
    # A denied step may stop the run, but earlier steps must have succeeded.
    completed = calls[:-1] if guard_denied else calls
    if any(call.get("is_error") is not False for call in completed):
        return "source discovery did not complete successfully"
    if not guard_denied and len(calls) != len(steps):
        return "missing the final source read"
    return None
