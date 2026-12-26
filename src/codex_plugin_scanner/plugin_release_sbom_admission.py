"""Native SBOM selection from opaque numeric package ranks, never SBOM content."""

from __future__ import annotations

import time
from collections.abc import Sequence
from typing import cast

from .guard.mdm.runtime_request import runtime_answer

_SCHEMA = "guard.release-sbom-admission.v1"
_FEATURE = "native-release-sbom-admission-v1"
_COMMAND = "release-sbom-admission"
_FRAME_ROWS = 32_768
_MAX_FRAMES = 128
_MAX_REPLY = 2 * 1024 * 1024
_ERROR = "native_release_sbom_admission_unavailable"
_Row = tuple[int, bool, bool]
_Winner = tuple[int, int]


class NativeReleaseSbomAdmissionError(ValueError):
    """The selected native projection cannot publish complete release evidence."""


def _read_winners(
    reply: dict[str, object], prior: list[_Winner], rows: list[_Row], start: int, cap: int
) -> tuple[bool, list[_Winner]]:
    raw, oversize = reply.get("winners"), reply.get("oversize")
    if (
        set(reply) != {"schema", "oversize", "winners"}
        or reply["schema"] != _SCHEMA
        or type(oversize) is not bool
        or not isinstance(raw, list)
    ):
        raise NativeReleaseSbomAdmissionError(_ERROR)
    supplied = cast(list[object], raw)
    if (oversize and len(supplied) != cap + 1) or (not oversize and len(supplied) > cap):
        raise NativeReleaseSbomAdmissionError(_ERROR)

    winners: dict[int, int] = {}
    previous = dict(prior)
    last_rank = -1
    for entry in supplied:
        if not isinstance(entry, list):
            raise NativeReleaseSbomAdmissionError(_ERROR)
        pair = cast(list[object], entry)
        if len(pair) != 2:
            raise NativeReleaseSbomAdmissionError(_ERROR)
        rank, ordinal = pair
        if type(rank) is not int or type(ordinal) is not int or rank <= last_rank or ordinal < 0:
            raise NativeReleaseSbomAdmissionError(_ERROR)
        if ordinal < start:
            if previous.get(rank) != ordinal:
                raise NativeReleaseSbomAdmissionError(_ERROR)
        else:
            offset = ordinal - start
            if offset >= len(rows):
                raise NativeReleaseSbomAdmissionError(_ERROR)
            actual_rank, unversioned_launcher, locked_name = rows[offset]
            if actual_rank != rank or (unversioned_launcher and locked_name):
                raise NativeReleaseSbomAdmissionError(_ERROR)
        winners[rank] = ordinal
        last_rank = rank

    if any(winners.get(rank) != ordinal for rank, ordinal in prior):
        raise NativeReleaseSbomAdmissionError(_ERROR)
    for offset, (rank, unversioned_launcher, locked_name) in enumerate(rows):
        if unversioned_launcher and locked_name:
            continue
        winner = winners.get(rank)
        if (winner is None and not oversize) or (winner is not None and winner > start + offset):
            raise NativeReleaseSbomAdmissionError(_ERROR)
    return oversize, list(winners.items())


def select_component_ordinals(
    exact_purls: Sequence[str], facts: Sequence[tuple[bool, bool]], cap: int
) -> list[int] | None:
    """Native selection, [] for native over-cap, None only before feature selection."""
    deadline = time.monotonic() + 15.0
    selected = False
    rows: list[_Row] = []
    prior: list[_Winner] = []
    start = 0

    def prepare() -> dict[str, object]:
        nonlocal selected, rows
        if not selected:
            selected = True
            ranking = {purl: rank for rank, purl in enumerate(sorted(set(exact_purls)))}
            rows = [
                (ranking[purl], unpinned, locked) for purl, (unpinned, locked) in zip(exact_purls, facts, strict=True)
            ]
        if time.monotonic() >= deadline:
            raise NativeReleaseSbomAdmissionError(_ERROR)
        return {
            "schema": _SCHEMA,
            "cap": cap,
            "start": start,
            "prior": prior,
            "rows": rows[start : start + _FRAME_ROWS],
        }

    try:
        for _ in range(_MAX_FRAMES):
            answer = runtime_answer(_FEATURE, _COMMAND, prepare, output_limit=_MAX_REPLY, deadline=deadline)
            if answer is None:
                if not selected:
                    return None
                raise NativeReleaseSbomAdmissionError(_ERROR)
            oversize, prior = _read_winners(answer, prior, rows[start : start + _FRAME_ROWS], start, cap)
            if oversize:
                return []
            start += _FRAME_ROWS
            if start >= len(rows):
                return [ordinal for _, ordinal in prior]
    except (OSError, RuntimeError, TypeError, ValueError):
        raise NativeReleaseSbomAdmissionError(_ERROR) from None
    raise NativeReleaseSbomAdmissionError(_ERROR)
