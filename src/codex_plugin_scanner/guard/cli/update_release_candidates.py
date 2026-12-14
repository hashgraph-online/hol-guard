"""Pure release-candidate selection for Guard update channels."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from typing import cast

from packaging.version import InvalidVersion, Version

MAX_ALPHA_LIVENESS_LOOKUPS = 3
_NATIVE_SCHEMA = "guard.update-release-candidate-plan.v1"
_NATIVE_LIMIT = 1024 * 1024
_NATIVE_FEATURE = "native-update-release-candidate-plan-v1"
_LONG_DIGITS = re.compile(r"[0-9]{20,}")
_SURROGATES = re.compile(r"[\ud800-\udfff]")
_MAX_NATIVE_VERSION_PART = "18446744073709551615"
PLAN_UNAVAILABLE_REASON = "native_update_candidate_plan_unavailable"
PLAN_UNAVAILABLE_MESSAGE = "HOL Guard could not verify its update candidates. The installed version stays in place."


class CandidatePlanUnavailableError(RuntimeError):
    """A selected native planner failed or returned an unbound plan."""


def unavailable_version_check(current_version: str, source: str) -> dict[str, object]:
    return {
        "source": source,
        "status": "unavailable",
        "current_version": current_version,
        "latest_version": None,
        "update_available": None,
        "reason_code": PLAN_UNAVAILABLE_REASON,
    }


def candidate_plan_unavailable(check: object) -> bool:
    return isinstance(check, dict) and cast("dict[str, object]", check).get("reason_code") == PLAN_UNAVAILABLE_REASON


def _published_input(payload: object, *, include_stable: bool, include_alpha: bool) -> dict[str, object]:
    package = cast("dict[str, object]", payload) if isinstance(payload, dict) else {}
    value = package.get("releases")
    releases = cast("dict[object, object]", value) if isinstance(value, dict) else {}
    return {
        "kind": "published",
        "include_stable": include_stable,
        "include_alpha": include_alpha,
        # File URLs and metadata are not needed. Preserve only the existing
        # input order, release spelling and each actual file's yanked flag.
        "releases": [
            [
                label,
                [
                    bool(cast("dict[str, object]", row).get("yanked"))
                    for row in cast("list[object]", files)
                    if isinstance(row, dict)
                ],
            ]
            for label, files in releases.items()
            if isinstance(label, str) and isinstance(files, list)
        ],
    }


def _wire_compatible_version(text: str) -> bool:
    # Packaging supports numeric version components wider than the native
    # parser's u64, and may carry legacy presentation strings JSON cannot bind.
    if _SURROGATES.search(text):
        return False
    for match in _LONG_DIGITS.finditer(text):
        digits = match[0].lstrip("0")
        if len(digits) > 20 or (len(digits) == 20 and digits > _MAX_NATIVE_VERSION_PART):
            return False
    return True


def _native_plan(inputs: dict[str, object], goal: str, *, max_lookups: int = 0) -> list[tuple[str, bool]] | None:
    from ..mdm.runtime_request import runtime_answer

    published = inputs["kind"] == "published"
    if published:
        labels = [label for label, _ in cast("list[tuple[str, list[bool]]]", inputs["releases"])]
        comparable = labels
    else:
        pairs = cast("list[tuple[str, str]]", inputs["candidates"])
        labels = [label for _, label in pairs]
        comparable = [version for version, _ in pairs]
    if not all(map(_wire_compatible_version, comparable)) or any(_SURROGATES.search(label) for label in labels):
        return None
    options: dict[str, object] = {"kind": goal}
    budget = max(0, min(max_lookups, _NATIVE_LIMIT))
    if goal != "newest":
        # A direct caller's budget is rarely greater than three. The wire
        # needn't represent more checks than there can be bounded input rows.
        options["lookups"] = budget
    dispatched = False

    def request() -> str | None:
        encoded = json.dumps({"schema": _NATIVE_SCHEMA, "input": inputs, "goal": options}, ensure_ascii=True)
        return encoded if len(encoded) <= _NATIVE_LIMIT else None

    def mark_dispatched() -> None:
        nonlocal dispatched
        dispatched = True

    reply = runtime_answer(
        _NATIVE_FEATURE,
        "update-release-candidate-plan",
        request,
        output_limit=_NATIVE_LIMIT + 16,
        timeout_seconds=5.0,
        on_dispatch=mark_dispatched,
    )
    if reply is None:
        if dispatched:
            raise CandidatePlanUnavailableError(PLAN_UNAVAILABLE_MESSAGE)
        return None
    if reply in (
        {"schema": _NATIVE_SCHEMA, "result": "input_limit"},
        {"schema": _NATIVE_SCHEMA, "result": "output_limit"},
    ):
        return None
    steps = reply.get("steps")
    if (
        reply.keys() != {"schema", "result", "steps"}
        or reply.get("schema") != _NATIVE_SCHEMA
        or reply.get("result") != "plan"
        or not isinstance(steps, list)
    ):
        raise CandidatePlanUnavailableError(PLAN_UNAVAILABLE_MESSAGE)
    given = {label.strip() for label in labels} if published else set(labels)
    plan: list[tuple[str, bool]] = []
    for row in cast("list[object]", steps):
        if not isinstance(row, dict):
            raise CandidatePlanUnavailableError(PLAN_UNAVAILABLE_MESSAGE)
        fields = cast("dict[str, object]", row)
        label, live = fields.get("label"), fields.get("check_liveness")
        if (
            fields.keys() != {"label", "check_liveness"}
            or not isinstance(label, str)
            or label not in given
            or type(live) is not bool
        ):
            raise CandidatePlanUnavailableError(PLAN_UNAVAILABLE_MESSAGE)
        plan.append((label, live))
    if sum(check for _, check in plan) > budget or (goal == "first_live" and any(not check for _, check in plan[:-1])):
        raise CandidatePlanUnavailableError(PLAN_UNAVAILABLE_MESSAGE)
    return plan


def _first_live(plan: list[tuple[str, bool]], alpha_is_live: Callable[[str], bool]) -> str | None:
    return next((label for label, check in plan if not check or alpha_is_live(label)), None)


def newest_pypi_version(
    payload: object,
    *,
    include_stable: bool,
    include_alpha: bool,
) -> str | None:
    """Return the newest available release admitted by the requested channels."""

    plan = _native_plan(_published_input(payload, include_stable=include_stable, include_alpha=include_alpha), "newest")
    if plan is not None:
        if len(plan) > 1 or any(check for _, check in plan):
            raise CandidatePlanUnavailableError(PLAN_UNAVAILABLE_MESSAGE)
        return plan[0][0] if plan else None
    candidates = _pypi_candidates(payload, include_stable=include_stable, include_alpha=include_alpha)
    if not candidates:
        return None
    return max(candidates, key=lambda candidate: candidate[0])[1]


def _pypi_candidates(
    payload: object,
    *,
    include_stable: bool,
    include_alpha: bool,
) -> list[tuple[Version, str]]:
    if not isinstance(payload, dict):
        return []
    releases = payload.get("releases")
    if not isinstance(releases, dict):
        return []
    candidates: list[tuple[Version, str]] = []
    for version_text, files in releases.items():
        if not isinstance(version_text, str) or not version_text.strip() or not _release_is_available(files):
            continue
        try:
            version = Version(version_text)
        except InvalidVersion:
            continue
        if version.is_prerelease:
            if not include_alpha or version.pre is None or version.pre[0] != "a":
                continue
        elif not include_stable:
            continue
        candidates.append((version, version_text.strip()))
    return candidates


def select_live_release(
    candidates: Iterable[tuple[Version, str]],
    *,
    alpha_is_live: Callable[[str], bool],
    max_lookups: int = MAX_ALPHA_LIVENESS_LOOKUPS,
) -> str | None:
    """Return the newest candidate that is stable or a still-published alpha.

    Retracting an alpha deletes its GitHub prerelease and tag, but PyPI keeps the
    upload. Candidates are walked newest first; a stable release is returned
    without any lookup, while an alpha is offered only when ``alpha_is_live``
    confirms it. At most ``max_lookups`` alphas are checked; every alpha beyond
    that budget is skipped so an unverifiable alpha is never offered.
    """

    rows = list(candidates)
    plan = _native_plan(
        {"kind": "explicit", "candidates": [(str(version), label) for version, label in rows]},
        "first_live",
        max_lookups=max_lookups,
    )
    if plan is not None:
        return _first_live(plan, alpha_is_live)
    return _legacy_first_live(rows, alpha_is_live, max_lookups)


def _legacy_first_live(
    candidates: Iterable[tuple[Version, str]], alpha_is_live: Callable[[str], bool], max_lookups: int
) -> str | None:
    lookups = 0
    for version, version_text in sorted(candidates, key=lambda candidate: candidate[0], reverse=True):
        if not version.is_prerelease:
            return version_text
        if lookups >= max_lookups:
            continue
        lookups += 1
        if alpha_is_live(version_text):
            return version_text
    return None


def live_release_candidates(
    candidates: Iterable[str],
    *,
    alpha_is_live: Callable[[str], bool],
    max_lookups: int = MAX_ALPHA_LIVENESS_LOOKUPS,
) -> list[str]:
    """Drop alphas that are retracted or unverified, keeping every stable candidate.

    Alphas are checked newest first with at most ``max_lookups`` lookups; alphas
    beyond that budget are dropped rather than offered unverified.
    """

    labels = [text.strip() for text in candidates]
    plan = _native_plan(
        {"kind": "explicit", "candidates": [(label, label) for label in labels]},
        "all_live",
        max_lookups=max_lookups,
    )
    if plan is not None:
        return [label for label, check in plan if not check or alpha_is_live(label)]
    parsed: list[tuple[Version, str]] = []
    for text in labels:
        try:
            parsed.append((Version(text.strip()), text.strip()))
        except InvalidVersion:
            continue
    live: list[str] = []
    lookups = 0
    for version, version_text in sorted(parsed, key=lambda candidate: candidate[0], reverse=True):
        if not version.is_prerelease:
            live.append(version_text)
            continue
        if lookups >= max_lookups:
            continue
        lookups += 1
        if alpha_is_live(version_text):
            live.append(version_text)
    return live


def newest_live_pypi_version(
    payload: object,
    *,
    alpha_is_live: Callable[[str], bool],
    max_lookups: int = MAX_ALPHA_LIVENESS_LOOKUPS,
) -> str | None:
    """Return the newest stable release or live alpha admitted by the alpha channel."""

    plan = _native_plan(
        _published_input(payload, include_stable=True, include_alpha=True), "first_live", max_lookups=max_lookups
    )
    if plan is not None:
        return _first_live(plan, alpha_is_live)
    return _legacy_first_live(
        _pypi_candidates(payload, include_stable=True, include_alpha=True), alpha_is_live, max_lookups
    )


def _release_is_available(files: object) -> bool:
    return isinstance(files, list) and any(
        isinstance(file_payload, dict) and not file_payload.get("yanked") for file_payload in files
    )


__all__ = [
    "MAX_ALPHA_LIVENESS_LOOKUPS",
    "PLAN_UNAVAILABLE_MESSAGE",
    "PLAN_UNAVAILABLE_REASON",
    "CandidatePlanUnavailableError",
    "candidate_plan_unavailable",
    "live_release_candidates",
    "newest_live_pypi_version",
    "newest_pypi_version",
    "select_live_release",
    "unavailable_version_check",
]
