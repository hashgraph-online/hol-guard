"""Exact, bounded native trust-rubric transport shared by report scorers."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TypeVar

from .checks.manifest_native import NativeManifestValidationError

Score = TypeVar("Score", int, float)


@dataclass(frozen=True, slots=True)
class RubricProtocol:
    label: str
    feature: str
    command: str
    request_schema: str
    result_schema: str
    rubric_sha256: str
    spec_sha256: str
    maximum: int


def project_scores(
    protocol: RubricProtocol,
    facts: Mapping[str, object],
    expected: list[Score | None],
    runtime: Callable[..., dict[str, object] | None],
) -> list[Score | None]:
    """Bind the selected reply to the exact bounded facts; only pre-selection absence falls back."""
    wire = json.dumps(
        {
            "schema": protocol.request_schema,
            "rubric_sha256": protocol.rubric_sha256,
            "spec_sha256": protocol.spec_sha256,
            "facts": facts,
        },
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
    )
    selected = False
    dispatched = False

    def build_selected_request() -> str:
        nonlocal selected
        selected = True
        return wire

    def mark_dispatched() -> None:
        nonlocal dispatched
        dispatched = True

    reply = runtime(
        protocol.feature,
        protocol.command,
        build_selected_request,
        output_limit=4096,
        deadline=time.monotonic() + 5.0,
        on_dispatch=mark_dispatched,
        bounded_input=True,
    )
    if reply is None and not selected and not dispatched:
        return expected
    if (
        not selected
        or not dispatched
        or reply is None
        or set(reply) != {"schema", "request_sha256", "scores"}
        or reply["schema"] != protocol.result_schema
        or reply["request_sha256"] != hashlib.sha256(wire.encode("ascii")).hexdigest()
        or not isinstance(reply["scores"], list)
        or len(reply["scores"]) != len(expected)
    ):
        raise NativeManifestValidationError(f"Invalid native {protocol.label} trust rubric result.")
    scores: list[Score | None] = []
    for value, observed in zip(reply["scores"], expected, strict=True):
        if observed is None and value is None:
            scores.append(None)
        elif (
            observed is not None
            and (
                type(value) is int
                if type(observed) is int
                else isinstance(value, (int, float)) and not isinstance(value, bool)
            )
            and 0 <= value <= protocol.maximum
            and value == observed
        ):
            scores.append(observed)
        else:
            raise NativeManifestValidationError(f"Invalid native {protocol.label} trust rubric score.")
    return scores
