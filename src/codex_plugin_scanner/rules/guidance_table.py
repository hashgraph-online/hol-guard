"""Canonical packaged public rule guidance shared with the native report projection."""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from importlib.resources import files
from typing import TypedDict, cast

GUIDANCE_SHA256 = "62ad096a83b63de5f97c1c8112aaa8b61e67825dd192ec1b358e2d38c9cb9935"


class VerificationRow(TypedDict):
    rule_id: str
    sha256: str
    source: str
    docs: str
    fixable: bool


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
