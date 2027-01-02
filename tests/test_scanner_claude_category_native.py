"""Native Claude category parity and selected-runtime boundary tests."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path

import pytest
from codex_plugin_scanner.checks import category_native, category_page, claude, claude_native, claude_observations
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from tests.scanner_claude_category_fixtures import cases, legacy, oracle_vectors

_FEATURE = "native-scanner-category-page-v2"
_ORACLE_NAME = "scanner_category_claude_parity.json"
if os.name == "nt":
    _ORACLE_NAME = "scanner_category_claude_windows_parity.json"
_ORACLE = Path(__file__).parents[1] / "rust/crates/guard-runtime/testdata" / _ORACLE_NAME


def test_finite_facts_match_frozen_legacy_oracle_without_source_text(tmp_path: Path) -> None:
    vectors = oracle_vectors(tmp_path)
    assert json.loads(json.dumps(vectors)) == json.loads(_ORACLE.read_text(encoding="utf-8"))
    for vector in vectors:
        wire = json.dumps({"slot_count": vector["slot_count"], "facts": vector["facts"]})
        assert "PRIVATE_" not in wire and str(tmp_path) not in wire
        assert "hooks/" not in wire and "skills/" not in wire


def test_deep_and_wide_observations_are_complete(tmp_path: Path) -> None:
    good = cases(tmp_path)[0][0][0]
    nested: object = {"path": "nonrelative"}
    for _ in range(100):
        nested = [nested]
    package = replace(good, raw_manifest={"nested": nested, "paths": [{"path": "invalid"}] * 513})
    prepared = claude_native.prepare_claude_facts([package], include_components=False, shared=False)
    assert prepared is not None
    facts, _ = prepared
    assert facts["packages"][0]["paths"] == [{"field": "path", "shape": "other"}] * 514


def test_selected_runtime_owns_whole_category_or_uses_bundled_prior_helper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    offers = runtime_offers(_FEATURE, allow_bundled_helper=True)
    kind = os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND")
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1" or kind in {"current", "previous"}:
        assert offers
    elif not offers:
        pytest.skip("Selected native scanner category not installed")
    original_transport = category_page.category_transport
    original_capture = claude_native.prepare_claude_facts
    calls, captures = [], []

    def transport():
        original = original_transport()

        def project(category, facts, slots):
            calls.append(category)
            assert "PRIVATE_" not in json.dumps(facts)
            return original(category, facts, slots)

        return project

    def capture(*args, **kwargs):
        captures.append(1)
        return original_capture(*args, **kwargs)

    for packages, include, shared in cases(tmp_path):
        expected = legacy(packages, include, shared)
        calls.clear()
        captures.clear()
        with monkeypatch.context() as patch:
            patch.setattr(category_page, "category_transport", transport)
            patch.setattr(claude_native, "prepare_claude_facts", capture)
            actual = (
                claude.run_shared_claude_checks(packages)
                if shared
                else claude.run_claude_checks(packages[0], include_components=include)
            )
        assert actual == expected
        assert calls == ["claude"] and captures == [1]
    assert not hasattr(claude, "_legacy_run_claude_checks")


def test_dispatched_refusal_never_rereads_or_falls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = cases(tmp_path)[0][0][0]
    attempts = []

    def refused(category, facts, slots):
        assert category == "claude" and "PRIVATE_" not in json.dumps(facts)
        attempts.append(1)
        raise category_native.NativeCategoryValidationError("native reply unavailable")

    monkeypatch.setattr(category_page, "category_transport", lambda: refused)
    with pytest.raises(category_native.NativeCategoryValidationError):
        claude.run_claude_checks(package)
    assert attempts == [1]


@pytest.mark.parametrize(
    ("case_index", "check_index", "change"),
    [
        (0, 0, {"applicable": False, "points": 0, "max_points": 0}),
        (0, 2, {"applicable": True}),
        (0, 4, {"completed": False}),
        (1, 4, {"completed": True}),
    ],
)
def test_bound_category_cannot_forge_applicability_or_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case_index: int, check_index: int, change: dict[str, object]
) -> None:
    packages, include, shared = cases(tmp_path)[case_index]
    assert not shared
    vector = json.loads(_ORACLE.read_text(encoding="utf-8"))[case_index]
    checks = vector["checks"]
    checks[check_index].update(change)
    monkeypatch.setattr(category_page, "category_transport", lambda: lambda *_args: checks)
    with pytest.raises(category_native.NativeCategoryValidationError):
        claude.run_claude_checks(packages[0], include_components=include)


@pytest.mark.parametrize("output_limit", [False, True])
def test_captured_refusal_does_not_reopen_observations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output_limit: bool
) -> None:
    packages, include, shared = cases(tmp_path)[7]
    assert include and shared
    original_read = claude_observations.read_text_file_within_root
    attempts, reads = [], []

    def record_read(root, path, **kwargs):
        reads.append(path)
        return original_read(root, path, **kwargs)

    def not_observe(*args, **kwargs):
        pytest.fail("A native refusal must not reopen a file or manifest")

    def refused(*args):
        attempts.append(1)
        (tmp_path / ".claude-plugin/plugin.json").unlink()
        (tmp_path / "hooks/hooks.json").write_text("{", encoding="utf-8")
        (tmp_path / "skills/good.md").unlink()
        patch.setattr(Path, "exists", not_observe)
        patch.setattr(claude_observations, "read_text_file_within_root", not_observe)
        raise category_native.NativeCategoryValidationError("output limit" if output_limit else "unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(claude_observations, "read_text_file_within_root", record_read)
        patch.setattr(category_page, "category_transport", lambda: refused)
        with pytest.raises(category_native.NativeCategoryValidationError):
            claude.run_shared_claude_checks(packages)
    assert attempts == [1]
    assert len(reads) == sum(len(p.components.get("hooks", ())) + len(p.components.get("skills", ())) for p in packages)


def test_component_observation_preserves_unreadable_and_relative_labels(
    tmp_path: Path, native_hook_force: Path
) -> None:
    good = cases(tmp_path)[0][0][0]
    (tmp_path / "hooks/bad-utf8.json").write_bytes(b"\xff")
    (tmp_path / "skills/bad-utf8.md").write_bytes(b"\xff")
    example = replace(
        good,
        components={"hooks": ("./hooks/bad-utf8.json", "./hooks/mixed.json"), "skills": ("./skills/bad-utf8.md",)},
    )
    result = claude.run_claude_checks(example)[-1]
    assert not result.completed
    assert [(finding.rule_id, finding.file_path) for finding in result.findings] == [
        ("CLAUDE_HOOKS_UNCHECKED", "hooks/hooks.json"),
        ("CLAUDE_HOOKS_UNCHECKED", "./hooks/bad-utf8.json"),
        ("CLAUDE_HOOKS_INVALID", str(Path("hooks/mixed.json"))),
        ("CLAUDE_SKILL_UNCHECKED", "./skills/bad-utf8.md"),
    ]


@pytest.mark.skipif(os.name != "posix", reason="portable symlink creation is unavailable")
def test_legacy_relative_label_is_lazy_for_a_differently_spelled_inside_file(
    tmp_path: Path, native_hook_force: Path
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    target = root / "custom.json"
    target.write_text('{"hooks":{}}', encoding="utf-8")
    alias = tmp_path / "alias"
    alias.symlink_to(root, target_is_directory=True)
    from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage

    package = NormalizedPackage(
        ecosystem=Ecosystem.CLAUDE,
        package_kind="single-plugin",
        root_path=root,
        components={"hooks": (str(alias / "custom.json"),)},
    )
    assert claude.run_claude_checks(package)[-1].passed
    target.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        claude.run_claude_checks(package)[-1]


def test_invalid_page_count_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    packages, include, _ = cases(tmp_path)[0]
    monkeypatch.setattr(category_page, "category_transport", lambda: lambda *_args: [])
    with pytest.raises(category_native.NativeCategoryValidationError, match="count mismatch"):
        claude.run_claude_checks(packages[0], include_components=include)
