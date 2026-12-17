"""The host-trigger catalog (GSB-T140) against its schema.

The catalog ships inside the native crate that compiles it into the box profile
(rust/crates/guard-command/src/host_triggers.v1.json); the schema lives with the other effect
contracts.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "contracts/effects/host-triggers.v1.schema.json").read_text(encoding="utf-8"))
CATALOG = json.loads((ROOT / "rust/crates/guard-command/src/host_triggers.v1.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)


def _errors(value: Any) -> list[str]:
    return [error.message for error in VALIDATOR.iter_errors(value)]


def test_schema_is_valid_and_closed() -> None:
    Draft202012Validator.check_schema(SCHEMA)
    assert SCHEMA["additionalProperties"] is False
    assert SCHEMA["properties"]["schemaVersion"] == {"const": "guard.host-triggers.v1"}


def test_catalog_validates() -> None:
    assert _errors(CATALOG) == []


def test_catalog_covers_the_adr_0024_surfaces() -> None:
    surfaces = {surface["id"]: surface for surface in CATALOG["surfaces"]}
    git = {entry for surface in surfaces.values() for entry in surface.get("gitDirectory", ())}
    assert {"config", "config.worktree", "config.lock", "hooks", "info"} <= git
    assert ".gitattributes" in surfaces["attribute-filter"]["workspaceFiles"]
    keys = set(surfaces["repository-config"]["configKeys"])
    assert {"core.fsmonitor", "core.hooksPath", "filter.*.clean", "include.path", "includeIf.*.path"} <= keys
    assert CATALOG["upstreamKeys"] == ["branch.*.remote", "branch.*.merge"]


def _surface(**fields: Any) -> dict[str, Any]:
    catalog = copy.deepcopy(CATALOG)
    catalog["surfaces"] = [{"id": "synthetic", "summary": "Synthetic surface.", **fields}]
    return catalog


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"workspaceFiles": [".."]},
        {"workspaceFiles": ["a/b"]},
        {"gitDirectory": ["/hooks"]},
        {"gitDirectory": ["hooks/../config"]},
        {"workspaceDirectories": ["a//b"]},
        {"workspaceFiles": ["x"], "configKeys": ["core"]},
        {"workspaceFiles": ["x"], "configKeys": ["a.b.c.d"]},
        {"workspaceFiles": ["x"], "extra": True},
    ],
)
def test_malformed_surfaces_are_refused(fields: dict[str, Any]) -> None:
    assert _errors(_surface(**fields))
