"""Pinned, shared SQL declarations owned by the native structural schema."""

from __future__ import annotations

import hashlib
import json
import textwrap
from functools import cache
from importlib.resources import files
from typing import cast

_SCHEMA_SHA = "d0d601ce0c27f2a108f8c5b397ae0d1b12e3323b9c1aa8715ff918f567952a1e"


@cache
def _statements() -> dict[str, str]:
    resource = files("codex_plugin_scanner").joinpath(
        "guard/contracts/data/runtime/sqlite-structural-statements.v1.json"
    )
    with resource.open("rb") as stream:
        raw = stream.read(128 * 1024 + 1).replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != _SCHEMA_SHA:
        raise ValueError("Structural schema digest mismatch.")
    return cast(dict[str, str], json.loads(raw))


def schema_sql(name: str, style: str = "raw", indent: int = 0) -> str:
    """Preserve historical SQLite schema spelling, including indentation."""
    statement = _statements()[name]
    if style == "raw":
        return statement
    pad = " " * indent
    if style == "indent":
        return "\n" + textwrap.indent(textwrap.dedent(statement).strip(), pad) + "\n" + pad
    if style == "first":
        return "\n" + pad + statement + "\n" + pad
    raise ValueError("Invalid structural schema presentation.")
