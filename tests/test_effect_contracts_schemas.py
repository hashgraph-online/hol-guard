"""Schemas for the silent sandbox effect model (contracts/effects).

The examples in contracts/effects/examples are synthetic, and the Rust types in
guard-contracts parse the same files (rust/crates/guard-contracts/tests/effect_contracts.rs).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
EFFECTS = ROOT / "contracts" / "effects"
NAMES = ("effect-class", "effect-record", "effect-policy", "harness-profile", "path-classes")


def _schemas() -> dict[str, dict[str, Any]]:
    return {name: json.loads((EFFECTS / f"{name}.v1.schema.json").read_text(encoding="utf-8")) for name in NAMES}


SCHEMAS = _schemas()
REGISTRY = Registry().with_resources((schema["$id"], Resource.from_contents(schema)) for schema in SCHEMAS.values())


def _validator(name: str) -> Draft202012Validator:
    return Draft202012Validator(SCHEMAS[name], registry=REGISTRY)


def _errors(name: str, value: Any) -> list[str]:
    return [error.message for error in _validator(name).iter_errors(value)]


def _example(name: str) -> dict[str, Any]:
    return json.loads((EFFECTS / "examples" / f"{name}.v1.example.json").read_text(encoding="utf-8"))


EXAMPLES = {name: _example(name) for name in NAMES}
CLASS_EXAMPLE = EXAMPLES["effect-class"]
RECORD_EXAMPLE = EXAMPLES["effect-record"]
POLICY_EXAMPLE = EXAMPLES["effect-policy"]
PROFILE_EXAMPLE = EXAMPLES["harness-profile"]
PATHS_EXAMPLE = EXAMPLES["path-classes"]


@pytest.mark.parametrize("name", NAMES)
def test_schema_is_valid_draft_2020_12(name: str) -> None:
    Draft202012Validator.check_schema(SCHEMAS[name])
    assert SCHEMAS[name]["additionalProperties"] is False
    assert SCHEMAS[name]["properties"]["schemaVersion"] == {"const": f"guard.{name}.v1"}


@pytest.mark.parametrize("name", NAMES)
def test_example_validates(name: str) -> None:
    assert _errors(name, EXAMPLES[name]) == []


@pytest.mark.parametrize("name", NAMES)
def test_unknown_field_is_rejected(name: str) -> None:
    value = copy.deepcopy(EXAMPLES[name])
    value["rawCommand"] = "synthetic"
    assert _errors(name, value)


@pytest.mark.parametrize("class_id", ["git", "Git.push", "git..push", "a.b.c.d.e", "git.push.*", ""])
def test_class_id_shape(class_id: str) -> None:
    value = dict(CLASS_EXAMPLE, id=class_id)
    assert _errors("effect-class", value)


def test_unknown_class_is_never_routine_or_relaxable() -> None:
    value = dict(CLASS_EXAMPLE, id="unknown", area="unknown", tier="held-crossing", target="none")
    assert _errors("effect-class", value) == []
    assert _errors("effect-class", dict(value, tier="routine-crossing"))
    assert _errors("effect-class", dict(value, relaxable=True))


def test_contained_class_has_no_remote_target() -> None:
    value = dict(CLASS_EXAMPLE, id="workspace.write", tier="contained", target="workspace-path")
    assert _errors("effect-class", value) == []
    assert _errors("effect-class", dict(value, target="git-remote-ref"))


def test_record_holds_digests_not_raw_identities() -> None:
    for field in ("targetDigest", "credentialDigest", "sessionDigest", "effectKey"):
        value = dict(RECORD_EXAMPLE, **{field: "origin main"})
        assert _errors("effect-record", value), field


def test_crossing_record_needs_key_and_digest() -> None:
    assert _errors("effect-record", dict(RECORD_EXAMPLE, effectKey=None))
    denied = dict(
        RECORD_EXAMPLE, kind="denied-attempt", verdict="denied", tier="denied", effectKey=None, effectDigest=None
    )
    assert _errors("effect-record", denied) == []


def test_release_is_an_authorization_of_a_held_crossing() -> None:
    released = dict(RECORD_EXAMPLE, kind="authorization", tier="held-crossing", verdict="released")
    assert _errors("effect-record", released) == []
    assert _errors("effect-record", dict(released, kind="crossing"))
    assert _errors("effect-record", dict(released, tier="routine-crossing"))


def test_contained_summary_sends_nothing_out() -> None:
    summary = dict(
        RECORD_EXAMPLE,
        kind="contained-summary",
        tier="contained",
        verdict="contained",
        bytesOut=0,
        pathClasses=["root"],
    )
    assert _errors("effect-record", summary) == []
    assert _errors("effect-record", dict(summary, bytesOut=1))
    assert _errors("effect-record", dict(summary, pathClasses=["/synthetic/path"]))


def test_policy_selects_classes_never_commands_or_tools() -> None:
    rule = {"id": "by-tool", "classes": ["git.push.*"], "tool": "Bash", "outcome": "silent"}
    assert _errors("effect-policy", dict(POLICY_EXAMPLE, rules=[rule]))
    rule = {"id": "by-text", "classes": ["git push --force"], "outcome": "silent"}
    assert _errors("effect-policy", dict(POLICY_EXAMPLE, rules=[rule]))


def test_profile_state_locations_are_templates() -> None:
    value = copy.deepcopy(PROFILE_EXAMPLE)
    value["stateLocations"] = ["/synthetic/home/.example-agent"]
    assert _errors("harness-profile", value)


BUILT_IN_PROFILES = ROOT / "rust" / "crates" / "guard-command" / "src" / "harness_profiles"


@pytest.mark.parametrize("path", sorted(BUILT_IN_PROFILES.glob("*.json")), ids=lambda path: path.name)
def test_built_in_harness_profiles_validate(path: Path) -> None:
    assert _errors("harness-profile", json.loads(path.read_text(encoding="utf-8"))) == []


@pytest.mark.parametrize(
    "entry",
    [
        {"server": "example_ui", "source": "stdio", "tools": ["show_panel"]},
        {"server": "example_ui", "source": "sdk", "tools": []},
        {"server": "example_ui", "source": "sdk", "tools": ["show_panel", "show_panel"]},
        {"server": "Example-UI", "source": "sdk", "tools": ["show_panel"]},
        {"server": "example_ui", "source": "sdk", "tools": ["show panel"]},
        {"server": "example_ui", "source": "sdk", "tools": ["show_panel"], "command": "node server.js"},
    ],
)
def test_profile_host_ui_tools_are_bounded(entry: dict[str, Any]) -> None:
    value = copy.deepcopy(PROFILE_EXAMPLE)
    value["hostUiTools"] = [entry]
    assert _errors("harness-profile", value)


@pytest.mark.parametrize("class_id", ["secret", "host-trigger", "guard-state", "outside-root"])
def test_protected_path_classes_are_always_denied(class_id: str) -> None:
    value = copy.deepcopy(PATHS_EXAMPLE)
    value["classes"] = [{"id": class_id, "boxAccess": "read-only", "patterns": ["{home}/.synthetic"]}]
    assert _errors("path-classes", value)


def test_root_is_journaled() -> None:
    value = copy.deepcopy(PATHS_EXAMPLE)
    value["classes"] = [{"id": "root", "boxAccess": "read-write-journaled", "patterns": ["{workspace}"]}]
    assert _errors("path-classes", value) == []
    value["classes"][0]["boxAccess"] = "box-owned"
    assert _errors("path-classes", value)


@pytest.mark.parametrize(
    ("name", "field", "valid"),
    [
        ("effect-class", "id", "git.push.force"),
        ("effect-record", "harness", "example-agent"),
        ("effect-policy", "id", "local.example"),
        ("harness-profile", "harness", "example-agent"),
    ],
)
def test_a_trailing_newline_never_satisfies_a_pattern(name: str, field: str, valid: str) -> None:
    value = copy.deepcopy(EXAMPLES[name])
    value[field] = valid
    assert _errors(name, value) == []
    value[field] = valid + "\n"
    assert _errors(name, value)


@pytest.mark.parametrize("selector", ["unknown", "git.push", "git.push.force", "git.*", "git.push.*", "a.b.c.*"])
def test_policy_selector_accepts_classes_and_short_prefixes(selector: str) -> None:
    rule = {"id": "synthetic", "classes": [selector], "outcome": "held"}
    assert _errors("effect-policy", dict(POLICY_EXAMPLE, rules=[rule])) == []


@pytest.mark.parametrize("selector", ["git", "a.b.c.d.*", "a.b.c.d.e", "git.*.push", "*"])
def test_policy_selector_rejects_bare_areas_and_long_prefixes(selector: str) -> None:
    rule = {"id": "synthetic", "classes": [selector], "outcome": "held"}
    assert _errors("effect-policy", dict(POLICY_EXAMPLE, rules=[rule]))


def test_record_chain_matches_its_sequence() -> None:
    first = dict(RECORD_EXAMPLE, sequence=0, previousRecordDigest=None)
    assert _errors("effect-record", first) == []
    assert _errors("effect-record", dict(first, previousRecordDigest="a" * 64))
    later = dict(RECORD_EXAMPLE, sequence=4, previousRecordDigest="a" * 64)
    assert _errors("effect-record", later) == []
    assert _errors("effect-record", dict(later, previousRecordDigest=None))


REGISTRY_SCHEMA = json.loads((EFFECTS / "effect-registry.v1.schema.json").read_text(encoding="utf-8"))
BUILT_IN_REGISTRY = json.loads((EFFECTS / "classes.v1.json").read_text(encoding="utf-8"))


def _registry_errors(value: Any) -> list[str]:
    validator = Draft202012Validator(REGISTRY_SCHEMA, registry=REGISTRY)
    return [error.message for error in validator.iter_errors(value)]


def test_built_in_registry_validates_with_unique_built_in_classes() -> None:
    Draft202012Validator.check_schema(REGISTRY_SCHEMA)
    assert _registry_errors(BUILT_IN_REGISTRY) == []
    ids = [entry["id"] for entry in BUILT_IN_REGISTRY["classes"]]
    assert len(ids) == len(set(ids))
    assert {entry["source"] for entry in BUILT_IN_REGISTRY["classes"]} == {"built-in"}


def test_registry_requires_exactly_one_unknown_class() -> None:
    classes = BUILT_IN_REGISTRY["classes"]
    without = [entry for entry in classes if entry["id"] != "unknown"]
    assert _registry_errors(dict(BUILT_IN_REGISTRY, classes=without))
    unknown = next(entry for entry in classes if entry["id"] == "unknown")
    assert _registry_errors(dict(BUILT_IN_REGISTRY, classes=[*classes, unknown]))
