"""Load the immutable host refusal catalog derived from native Rust contracts."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from importlib.resources import files
from typing import cast

_CATALOG_SHA256 = "295102b8d0d4dcc2202e268323067a3b27f1a6e0d330006a4138af9e6e3670cb"
_MAX_CATALOG_BYTES = 64 * 1024
_SCHEMA = "guard.native-host-refusal-catalog.v1"


@dataclass(frozen=True, slots=True)
class RefusalCatalog:
    approval: frozenset[str]
    lifecycle: frozenset[str]
    command_control: frozenset[str]
    generic: frozenset[str]


def _decode_catalog(raw: bytes) -> RefusalCatalog:
    if len(raw) > _MAX_CATALOG_BYTES or hashlib.sha256(raw).hexdigest() != _CATALOG_SHA256:
        raise ValueError("Invalid packaged native host refusal catalog.")
    parsed = cast(object, json.loads(raw))
    if not isinstance(parsed, dict):
        raise ValueError("Invalid packaged native host refusal catalog.")
    value = cast(dict[str, object], parsed)
    if value.get("schema") != _SCHEMA or set(value) != {
        "schema",
        "approval",
        "lifecycle",
        "command_control",
        "generic",
    }:
        raise ValueError("Invalid packaged native host refusal catalog.")

    def codes(key: str) -> frozenset[str]:
        rows = value[key]
        if not isinstance(rows, list):
            raise ValueError("Invalid packaged native host refusal catalog.")
        entries = cast(list[object], rows)
        result = frozenset(row for row in entries if isinstance(row, str))
        if len(result) != len(entries):
            raise ValueError("Invalid packaged native host refusal catalog.")
        return result

    return RefusalCatalog(
        approval=codes("approval"),
        lifecycle=codes("lifecycle"),
        command_control=codes("command_control"),
        generic=codes("generic"),
    )


def _load_catalog() -> RefusalCatalog:
    resource = files("codex_plugin_scanner").joinpath("guard/contracts/data/runtime/host-refusal-codes.v1.json")
    with resource.open("rb") as stream:
        return _decode_catalog(stream.read(_MAX_CATALOG_BYTES + 1))


HOST_REFUSAL_CATALOG = _load_catalog()
