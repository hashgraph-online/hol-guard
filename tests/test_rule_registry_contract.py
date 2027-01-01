"""The native-owned public guidance table replaces the historical Python copies."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict

import pytest

from codex_plugin_scanner.models import Severity
from codex_plugin_scanner.rules import registry
from codex_plugin_scanner.rules.guidance_table import guidance_table


def assert_complete_historical_rule_registry_contract() -> None:
    # Captured from the pre-retirement Python registry, before removing its
    # duplicated report text. Cover every registered, package and analyzer rule
    # and an unknown identifier, including the distinct safe-example precedence.
    table = guidance_table()
    ids = sorted(
        set(table["specs"])
        | set(table["package"])
        | set(table["analyzer"])
        | set(table["published"])
        | {"SYNTHETIC_UNKNOWN_RULE"}
    )
    snapshot = {
        "weights": registry.CATEGORY_WEIGHTS,
        "specs": [asdict(rule) for rule in registry.list_rule_specs()],
        "queries": [
            [rule, registry.has_rule_spec(rule), registry.get_rule_safe_example(rule), registry.get_rule_docs_url(rule)]
            for rule in ids
        ],
    }
    wire = json.dumps(snapshot, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()
    assert len(ids) == 374
    assert len(snapshot["specs"]) == 38
    assert hashlib.sha256(wire).hexdigest() == "b7b98e635b4e9180a7e8582b6209aad1b5a6b69cb3a5eeb301bd66aee197620a"


def test_complete_historical_rule_registry_contract() -> None:
    assert_complete_historical_rule_registry_contract()


def test_guidance_cannot_grant_fixer_authority(monkeypatch: pytest.MonkeyPatch) -> None:
    table = guidance_table()
    safe, dangerous, docs, _ = table["specs"]["README_MISSING"]
    # An inconsistent table cannot create an executable fix or silently remove one.
    monkeypatch.setitem(table["specs"], "README_MISSING", (safe, dangerous, docs, False))
    with pytest.raises(ValueError, match="fixer authority disagree"):
        registry._rule("README_MISSING", "best-practices", Severity.LOW, 3, "readme-missing", fixable=True)
