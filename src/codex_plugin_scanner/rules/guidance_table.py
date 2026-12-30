"""Canonical packaged public rule guidance shared with the native report projection."""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from importlib.resources import files
from typing import TypedDict, cast

GUIDANCE_SHA256 = "6c20d61f59acc3a550d5188d3724ae12fac3b58ff9ae84224ad9c9f98f4394dc"


class GuidanceTable(TypedDict):
    schema: str
    docs_root: str
    published: dict[str, str]
    package: dict[str, tuple[str, str, str]]
    analyzer: dict[str, tuple[str, str, str, str]]
    specs: dict[str, tuple[str, str, str, bool]]
    verification: dict[str, str]


@lru_cache(maxsize=1)
def guidance_table() -> GuidanceTable:
    resource = files("codex_plugin_scanner").joinpath("guard/contracts/data/scanner/rule-guidance.v1.json")
    with resource.open("rb") as stream:
        raw = stream.read(512 * 1024 + 1).replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != GUIDANCE_SHA256:
        raise ValueError("Packaged scanner rule guidance digest mismatch.")
    return cast(GuidanceTable, json.loads(raw))
