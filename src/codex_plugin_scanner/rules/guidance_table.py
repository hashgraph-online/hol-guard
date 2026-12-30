"""Canonical packaged public rule guidance shared with the native report projection."""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from importlib.resources import files
from typing import TypedDict, cast

GUIDANCE_SHA256 = "2c58926f943dc89df079f7630ee8d8a0ec05fb3c71f0aab2e9f638a2954337d1"


class VerificationRow(TypedDict):
    rule_id: str
    sha256: str


class GuidanceTable(TypedDict):
    schema: str
    docs_root: str
    published: dict[str, str]
    package: dict[str, tuple[str, str, str]]
    analyzer: dict[str, tuple[str, str, str, str]]
    specs: dict[str, tuple[str, str, str, bool]]
    verification: list[VerificationRow]


@lru_cache(maxsize=1)
def guidance_table() -> GuidanceTable:
    resource = files("codex_plugin_scanner").joinpath("guard/contracts/data/scanner/rule-guidance.v1.json")
    with resource.open("rb") as stream:
        raw = stream.read(512 * 1024 + 1).replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != GUIDANCE_SHA256:
        raise ValueError("Packaged scanner rule guidance digest mismatch.")
    return cast(GuidanceTable, json.loads(raw))
