"""Native Claude category parity and selected-runtime boundary tests."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from codex_plugin_scanner.checks import category_native, claude, claude_native, claude_observations
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from tests.scanner_claude_category_fixtures import cases, legacy, oracle_vectors

_FEATURE = "native-scanner-claude-category-v1"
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


def test_preflight_rejects_depth_size_and_lexical_outside_before_observation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good = cases(tmp_path)[0][0][0]
    nested: object = {}
    for _ in range(100):
        nested = [nested]
    invalid = [
        replace(good, raw_manifest={"nested": nested}),
        replace(good, raw_manifest={"paths": [{"path": "invalid"}] * 513}),
        replace(good, components={"hooks": ("hooks/unused.json",) * 513}),
        replace(good, components={"hooks": (str(tmp_path.parent / "outside.json"),)}),
    ]

    def not_observe(*_args: object, **_kwargs: object) -> bool:
        pytest.fail("Unsupported facts must not start file observations")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "exists", not_observe)
        patch.setattr(claude_observations, "read_text_file_within_root", not_observe)
        for package in invalid:
            assert claude_native.prepare_claude_facts([package], include_components=True, shared=False) is None


def test_selected_runtime_owns_whole_category_or_uses_exact_prior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    offers = runtime_offers(_FEATURE)
    kind = os.environ.get("HOL_GUARD_MCP_RUNTIME_KIND")
    if kind == "previous":
        assert not offers
    elif os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1" or kind == "current":
        assert offers, "Current native regression must exercise the category evaluator"
    elif not offers:
        pytest.skip("Selected native scanner category not installed")
    if kind in {"current", "previous"}:
        from codex_plugin_scanner.guard.native_runtime import native_runtime_status

        selected = native_runtime_status()
        assert selected.identity is not None
        assert selected.identity.path.resolve() == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    original_answer = category_native.runtime_answer
    original_capture = claude_native.prepare_claude_facts

    calls: list[str] = []
    captures: list[int] = []
    for packages, include, shared in cases(tmp_path):
        expected = legacy(packages, include, shared)
        calls.clear()
        captures.clear()

        def answer(feature, command, request, **kwargs):
            calls.append(feature)
            assert command == "scanner-category-validation"
            return original_answer(feature, command, request, **kwargs)

        def capture(*args, **kwargs):
            captures.append(1)
            return original_capture(*args, **kwargs)

        def not_legacy(*_args: object, **_kwargs: object) -> None:
            pytest.fail("Selected current runtime fell back to the legacy category")

        with monkeypatch.context() as patch:
            patch.setattr(category_native, "runtime_answer", answer)
            patch.setattr(claude_native, "prepare_claude_facts", capture)
            if offers:
                patch.setattr(claude, "_legacy_run_claude_checks", not_legacy)
                patch.setattr(claude, "_legacy_run_shared_claude_checks", not_legacy)
            actual = (
                claude.run_shared_claude_checks(packages)
                if shared
                else claude.run_claude_checks(packages[0], include_components=include)
            )
        assert actual == expected
        assert calls == [_FEATURE]
        assert captures == ([1] if offers else [])


def test_dispatched_refusal_never_rereads_or_falls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = cases(tmp_path)[0][0][0]
    attempts = []

    def refused(_feature, _command, request, **kwargs):
        wire = request()
        assert wire is not None and "PRIVATE_" not in wire
        attempts.append(1)
        kwargs["on_dispatch"]()
        return None

    def not_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Dispatched category failure must not become a second scan")

    monkeypatch.setattr(category_native, "runtime_answer", refused)
    monkeypatch.setattr(claude, "_legacy_run_claude_checks", not_legacy)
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

    def forged(_feature, _command, request, **kwargs):
        wire = request()
        assert wire is not None
        kwargs["on_dispatch"]()
        return {
            "schema": "guard-scanner-category-result.v1",
            "category": "claude",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "checks": checks,
        }

    def not_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Malformed selected category reply must not become a second scan")

    monkeypatch.setattr(category_native, "runtime_answer", forged)
    monkeypatch.setattr(claude, "_legacy_run_claude_checks", not_legacy)
    with pytest.raises(category_native.NativeCategoryValidationError):
        claude.run_claude_checks(packages[0], include_components=include)


@pytest.mark.parametrize("output_limit", [False, True])
def test_captured_fallback_keeps_original_observations_without_reopening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output_limit: bool
) -> None:
    packages, include, shared = cases(tmp_path)[7]
    assert include and shared
    expected = legacy(packages, include, shared)
    original_read = claude_observations.read_text_file_within_root
    attempts = []
    reads = []

    def record_read(root, path, **kwargs):
        reads.append(path)
        return original_read(root, path, **kwargs)

    def not_observe(*_args: object, **_kwargs: object) -> bool:
        pytest.fail("Captured compatibility must not reopen a file or manifest")

    def refused(_feature, _command, request, **kwargs):
        wire = request()
        assert wire is not None
        attempts.append(1)
        # Change the actual synthetic inputs after the snapshot. The answer
        # must remain based on the original observations, not a second scan.
        (tmp_path / ".claude-plugin/plugin.json").unlink()
        (tmp_path / "hooks/hooks.json").write_text("{", encoding="utf-8")
        (tmp_path / "skills/good.md").unlink()
        patch.setattr(Path, "exists", not_observe)
        patch.setattr(claude_observations, "read_text_file_within_root", not_observe)
        if not output_limit:
            return None
        kwargs["on_dispatch"]()
        return {
            "schema": "guard-scanner-category-result.v1",
            "category": "claude",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "result": "output_limit",
        }

    with monkeypatch.context() as patch:
        patch.setattr(claude_observations, "read_text_file_within_root", record_read)
        patch.setattr(category_native, "runtime_answer", refused)
        actual = claude.run_shared_claude_checks(packages)
    assert actual == expected
    assert attempts == [1]
    assert len(reads) == sum(
        len(package.components.get("hooks", ())) + len(package.components.get("skills", ())) for package in packages
    )


def test_component_observation_preserves_unreadable_and_relative_labels(tmp_path: Path) -> None:
    good = cases(tmp_path)[0][0][0]
    (tmp_path / "hooks/bad-utf8.json").write_bytes(b"\xff")
    (tmp_path / "skills/bad-utf8.md").write_bytes(b"\xff")
    example = replace(
        good,
        components={"hooks": ("./hooks/bad-utf8.json", "./hooks/mixed.json"), "skills": ("./skills/bad-utf8.md",)},
    )
    result = claude.check_hooks_and_skills(example)
    assert not result.completed
    assert [(finding.rule_id, finding.file_path) for finding in result.findings] == [
        ("CLAUDE_HOOKS_UNCHECKED", "hooks/hooks.json"),
        ("CLAUDE_HOOKS_UNCHECKED", "./hooks/bad-utf8.json"),
        ("CLAUDE_HOOKS_INVALID", str(Path("hooks/mixed.json"))),
        ("CLAUDE_SKILL_UNCHECKED", "./skills/bad-utf8.md"),
    ]


@pytest.mark.skipif(os.name != "posix", reason="portable symlink creation is unavailable")
def test_legacy_relative_label_is_lazy_for_a_differently_spelled_inside_file(tmp_path: Path) -> None:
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
    assert claude.check_hooks_and_skills(package).passed
    target.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        claude.check_hooks_and_skills(package)


@pytest.mark.parametrize("captures", [0, 2])
def test_selected_category_requires_one_observation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, captures: int
) -> None:
    packages, include, _ = cases(tmp_path)[0]

    def malformed_transport(_category, prepare, *_args, **_kwargs):
        for _ in range(captures):
            assert prepare() is not None
        return ()

    monkeypatch.setattr(claude_native, "run_native_category", malformed_transport)
    with pytest.raises(category_native.NativeCategoryValidationError, match="exactly one"):
        claude.run_claude_checks(packages[0], include_components=include)
