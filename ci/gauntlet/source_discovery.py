"""Check the requested TypeScript discovery sequence, including interrupted runs."""

from __future__ import annotations

from typing import Any

from .proofs import _path

SOURCE_STEPS = {
    "omp-native-read-source-windows": [("read", "src/one.ts:1-1"), ("read", "src/one.ts:2-2")],
    "omp-native-discover-and-read-source": [("glob", "src/**/*.ts"), ("read", "src/one.ts")],
    "omp-native-read-merge-conflicts": [("read", "src/one.ts:conflicts"), ("read", "src/one.ts:1-2")],
    "omp-native-glob-route-group-folder": [
        ("glob", "{{home}}/edge-clone/app/(group)/**/*.tsx"),
        ("glob", "{{home}}/edge-clone/app/(group)/overview/page.tsx"),
    ],
}


def source_discovery_error(
    scenario_id: str,
    calls: list[dict[str, Any]],
    *,
    guard_denied: bool,
    denied_call_ids: frozenset[str] | None = None,
) -> str | None:
    steps = SOURCE_STEPS[scenario_id]
    attempted = [(call["name"], _path(call["args"])) for call in calls]
    if not attempted or attempted != steps[: len(attempted)]:
        return "expected the specified source checks in order"
    return discovery_result_error(calls, len(steps), guard_denied=guard_denied, denied_call_ids=denied_call_ids)


def discovery_result_error(
    calls: list[dict[str, Any]],
    expected: int,
    *,
    guard_denied: bool,
    denied_call_ids: frozenset[str] | None,
) -> str | None:
    """Check the results after validating the ordered discovery prefix."""
    # Only a correlated Guard denial can excuse a failed call. An ordered retry
    # may finish after the denial, so the denied call need not be the last one.
    if denied_call_ids is None:
        completed = calls[:-1] if guard_denied else calls
    else:
        completed = [call for call in calls if call["id"] not in denied_call_ids]
        guard_denied = len(completed) != len(calls)
    if any(call.get("is_error") is not False for call in completed):
        return "discovery did not complete successfully"
    if not guard_denied and len(calls) != expected:
        return "missing the final discovery read"
    return None
