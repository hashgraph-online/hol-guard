"""A command matched by a delivered extension keeps its review.

The native runtime matches commands against the catalog the device has active,
which can hold extensions this package was not built with. Naming those matches
from the built-in catalog alone turned every one of them into "unavailable".
"""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.extension_controls import extension_control_test_api as test_api
from codex_plugin_scanner.guard.runtime import command_evaluation, command_inspection
from codex_plugin_scanner.guard.runtime import native_command_evaluation as bridge
from codex_plugin_scanner.guard.runtime.command_extensions import BUILT_IN_COMMAND_EXTENSION_REGISTRY
from codex_plugin_scanner.guard.runtime.generated_command_catalog import GeneratedCommandCatalog
from codex_plugin_scanner.guard.runtime.generated_command_catalog_loader import _extension

_COMMAND = "fixture-cli destroy --yes"
_DELIVERED = "command.delivered-fixture"


@pytest.fixture
def delivered() -> GeneratedCommandCatalog:
    """A catalog holding one extension the built-in catalog does not."""

    source = next(item for item in BUILT_IN_COMMAND_EXTENSION_REGISTRY.extensions if item.rules)
    packaged = resources.files("codex_plugin_scanner.guard").joinpath(
        "contracts/data/extensions/command-catalog.v1.json"
    )
    document = json.loads(packaged.read_text(encoding="utf-8"))
    raw = next(item for item in document["catalog"] if item["extension_id"] == source.extension_id)
    renamed = json.loads(json.dumps(raw).replace(source.extension_id, _DELIVERED))
    catalog = GeneratedCommandCatalog((_extension(renamed),))
    assert BUILT_IN_COMMAND_EXTENSION_REGISTRY.get(_DELIVERED) is None
    assert catalog.get(_DELIVERED) is not None
    return catalog


def _decision() -> dict[str, object]:
    return {
        "action": "review",
        "disposition": "review",
        "controlling_reasons": [],
        "reasons": [],
        "proof_routes": [],
        "schema_version": "guard.effect-decision.v1",
    }


@pytest.fixture
def native_match(monkeypatch: pytest.MonkeyPatch, delivered: GeneratedCommandCatalog) -> dict[str, object]:
    """Have the native runtime report a match owned by the delivered extension."""

    extension = delivered.get(_DELIVERED)
    assert extension is not None
    rule = extension.rules[0]
    identity = {"extension_id": extension.extension_id, "rule_id": rule.rule_id, "matcher_evidence": []}
    effect: dict[str, object] = {
        "minimum_action": "review",
        "extension_observations": [{**identity, "safe_variants": [], "uncertainty_reasons": []}],
        "matches": [{**identity, "action_class": "fixture destructive command", "reason": "Deletes the fixture."}],
        "controlling_action_class": "fixture destructive command",
        "controlling_reason": "Deletes the fixture.",
        "controlling_rule_id": rule.rule_id,
        "decision_plane": _decision(),
        "baseline_decision": _decision(),
        "risk_classes": [],
        "control_resolution": {
            "composed": {"global_lockdown": False, "controls": [], "failures": []},
            "blocked": False,
            "factors": [],
            "failures": [],
            "explicitly_enabled_permission_ids": [],
        },
    }
    snapshot = SimpleNamespace(private_evidence=None, authority_failure=None, revision=1)
    review = bridge.NativeCommandReview(
        _COMMAND, object(), {"minimum_action": "review"}, snapshot, Path("."), None, None
    )
    monkeypatch.setattr(command_evaluation, "_wire_item", lambda entry: (SimpleNamespace(**_item(entry)), {}))
    monkeypatch.setattr(command_evaluation, "command_effect_decide_native", lambda **_kwargs: effect)
    monkeypatch.setattr(bridge, "native_command_review", lambda *_args, **_kwargs: review)
    return effect


def _item(entry: command_evaluation.CommandEvaluationInput) -> dict[str, object]:
    return {
        "command_text": entry.command_text,
        "canonical_command": {},
        "native_extension_evidence": {},
        "control_snapshot": {},
        "compatibility_action_class": None,
        "compatibility_reason": None,
        "workflow_authorization": None,
        "cwd": None,
        "home_dir": None,
    }


def test_test_lab_reports_a_match_owned_by_a_delivered_extension(
    tmp_path: Path, native_match: dict[str, object], delivered: GeneratedCommandCatalog
) -> None:
    current = SimpleNamespace(health=SimpleNamespace(value="protected"), revision=1, catalog_digest="")
    result = test_api.evaluate_extension_control_test(
        registry=delivered,
        runtime=SimpleNamespace(current=lambda: current),
        guard_home=tmp_path,
        payload={"command": _COMMAND},
    )

    assert result.get("status") != "native_unavailable"
    assert result["decision"] == "ask-first"
    assert [match["rule_id"] for match in result["matches"]] == [native_match["controlling_rule_id"]]
    assert {match["extension_id"] for match in result["matches"]} == {_DELIVERED}


def test_review_still_refuses_an_extension_outside_the_active_catalog(
    tmp_path: Path, native_match: dict[str, object], delivered: GeneratedCommandCatalog
) -> None:
    """The answer is refused, never downgraded, when nobody can name its owner."""

    assert bridge.review_command_native(_COMMAND, guard_home=tmp_path, registry=delivered) is not None
    assert bridge.review_command_native(_COMMAND, guard_home=tmp_path) is None

    native_match["matches"][0]["rule_id"] = f"{_DELIVERED}.not-a-rule"
    assert bridge.review_command_native(_COMMAND, guard_home=tmp_path, registry=delivered) is None


def test_inspection_names_extensions_from_the_catalog_it_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, delivered: GeneratedCommandCatalog
) -> None:
    class ProjectedError(Exception):
        """Stops the inspection once both projections have been asked for."""

    seen: list[object] = []
    reviewed = SimpleNamespace(
        evaluation=SimpleNamespace(command=object()), payload={"explicitly_benign": False}, snapshot=None
    )

    def review(*_args: object, **kwargs: object) -> object:
        seen.append(kwargs["registry"])
        return reviewed

    def project(*_args: object, **kwargs: object) -> object:
        seen.append(kwargs["registry"])
        raise ProjectedError

    monkeypatch.setattr(command_inspection, "review_command_native", review)
    monkeypatch.setattr(command_inspection, "evaluate_command", project)
    monkeypatch.setattr(
        command_inspection,
        "extract_sensitive_tool_action_request",
        lambda *_args, **_kwargs: SimpleNamespace(action_class="fixture", reason="fixture"),
    )
    with pytest.raises(ProjectedError):
        command_inspection.inspect_command(
            _COMMAND, cwd=tmp_path, home_dir=tmp_path, guard_home=tmp_path, registry=delivered
        )
    assert seen == [delivered, delivered]


def test_a_settings_change_in_progress_is_not_read_as_a_mixed_state() -> None:
    """The catalog and its snapshot are swapped one after the other."""

    before = SimpleNamespace(catalog_digest="before")
    after = SimpleNamespace(catalog_digest="after")
    reads = iter([(before, after), (before, after), (after, after)])
    assert test_api.matching_controls(lambda: next(reads)) == (after, after)


def test_a_mixed_state_that_never_settles_still_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(test_api, "_MATCH_WAIT_SECONDS", 0.02)
    mixed = (SimpleNamespace(catalog_digest="before"), SimpleNamespace(catalog_digest="after"))
    assert test_api.matching_controls(lambda: mixed) == mixed
