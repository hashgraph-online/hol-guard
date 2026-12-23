"""Strict JSON decoding and exact plan file commitments for offline comparisons."""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
from typing import Any

from .input_evidence import input_digest


def _unique(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field in comparison JSON")
        result[key] = value
    return result


def _number(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite number in comparison JSON")
    return value


def read_json(path: Path, *, expected_sha256: str | None = None) -> dict:
    data = path.read_bytes()
    if expected_sha256 is not None and hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError("plan file does not match its preregistered SHA-256")
    value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_float=_number, parse_constant=_number)
    if not isinstance(value, dict):
        raise ValueError("expected a comparison JSON object")
    return value


def write_plan(path: Path, roster: dict) -> str:
    """Create a new plan and return the digest of the bytes written, including the final newline."""
    data = (json.dumps(roster, allow_nan=False, indent=2) + "\n").encode("utf-8")
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        stream.write(data)
    return hashlib.sha256(data).hexdigest()


def check_plan(document: dict, plan: dict) -> None:
    """Only the observation slots may change between assignment and analysis."""
    from .paired_efficacy import summarize

    summarize(plan)
    if not plan["trials"] or any(row["observation"] is not None for row in plan["trials"]):
        raise ValueError("the preregistered plan must have assignments with null observations")
    trials = document.get("trials")
    if not isinstance(trials, list) or not all(isinstance(row, dict) for row in trials):
        raise ValueError("expected a list of trials")
    if any("observation" not in row for row in trials):
        raise ValueError("keep each observation slot, even when its value is null")
    stripped = {**document, "trials": [{**row, "observation": None} for row in trials]}
    if input_digest(stripped) != input_digest(plan):
        raise ValueError("assignments or run order differ from the preregistered plan")
