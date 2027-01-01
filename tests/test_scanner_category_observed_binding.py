"""Bound scanner outputs may not erase or reorder observed category diagnostics."""

from __future__ import annotations

import copy
import hashlib
import json
import os
from dataclasses import asdict
from pathlib import Path

import pytest

from codex_plugin_scanner.checks import category_native
from codex_plugin_scanner.checks.category_observed_binding import require_observed_checks
from codex_plugin_scanner.checks.claude_category_binding import claude_bindings
from codex_plugin_scanner.checks.gemini_category_binding import gemini_bindings
from codex_plugin_scanner.checks.manifest_native import _check

_RUNTIME = Path(__file__).parents[1] / "rust/crates/guard-runtime"


def _claude_vectors(windows: bool = False):
    name = "scanner_category_claude_windows_parity.json" if windows else "scanner_category_claude_parity.json"
    return json.loads((_RUNTIME / "testdata" / name).read_text(encoding="utf-8"))


def _gemini_vectors():
    return json.loads((_RUNTIME / "src/scanner_category_gemini_oracle.json").read_text(encoding="utf-8"))


def _render(value, slots):
    if isinstance(value, str):
        return category_native._render(value, slots)
    if isinstance(value, list):
        return [_render(item, slots) for item in value]
    if isinstance(value, dict):
        return {key: _render(item, slots) for key, item in value.items()}
    return value


@pytest.mark.parametrize("windows", [False, True])
@pytest.mark.parametrize("index", range(9))
def test_claude_frozen_outcomes_match_observed_binding(windows: bool, index: int) -> None:
    vector = _claude_vectors(windows)[index]
    slots = tuple(f"synthetic-{slot}" for slot in range(vector["slot_count"]))
    checks = tuple(_check(row) for row in _render(vector["checks"], slots))
    require_observed_checks(checks, claude_bindings(vector["facts"], slots))


@pytest.mark.parametrize("index", range(14))
def test_gemini_frozen_outcomes_match_observed_binding(index: int) -> None:
    vector = _gemini_vectors()[index]
    checks = tuple(_check(row) for row in vector["expected"])
    require_observed_checks(checks, gemini_bindings(vector["facts"], vector["slots"]))


def _assert_rejected(rows, expected):
    with pytest.raises(category_native.NativeCategoryValidationError):
        require_observed_checks(tuple(_check(row) for row in rows), expected)


def test_claude_version_cannot_be_forged_to_full_score() -> None:
    vector = _claude_vectors()[1]
    slots = tuple(f"synthetic-{slot}" for slot in range(vector["slot_count"]))
    rows = _render(vector["checks"], slots)
    assert rows[1]["findings"][0]["rule_id"] == "CLAUDE_VERSION_INVALID_TYPE"
    rows[1].update(passed=True, points=5, findings=[], message="Claude required fields are present.")
    _assert_rejected(rows, claude_bindings(vector["facts"], slots))


@pytest.mark.parametrize("windows", [False, True])
def test_claude_shared_union_rejects_missing_reordered_or_misbound_findings(windows: bool) -> None:
    vector = _claude_vectors(windows)[7]
    slots = tuple(f"synthetic-{slot}" for slot in range(vector["slot_count"]))
    expected = claude_bindings(vector["facts"], slots)
    rows = _render(vector["checks"], slots)
    assert len(rows[4]["findings"]) >= 2
    for mode in ("drop", "reverse", "location", "description", "completed", "message", "title", "remediation"):
        forged = copy.deepcopy(rows)
        row = forged[4]
        if mode == "drop":
            row["findings"].pop()
        elif mode == "reverse":
            row["findings"].reverse()
        elif mode == "location":
            row["findings"][0]["file_path"] = "synthetic-wrong"
        elif mode == "description":
            row["findings"][0]["description"] = "Synthetic false finding"
        elif mode == "completed":
            row["completed"] = not row["completed"]
        elif mode == "title":
            row["findings"][0]["title"] = "Synthetic false title"
        elif mode == "remediation":
            row["findings"][0]["remediation"] = "No changes required"
        else:
            row["message"] = "Claude hooks and skills passed parse checks."
        _assert_rejected(forged, expected)


@pytest.mark.parametrize(
    "mode",
    [
        "commands_pass",
        "remote_pass",
        "remote_drop",
        "remote_reverse",
        "remote_location",
        "hook_complete",
        "message",
        "title",
        "remediation",
    ],
)
def test_gemini_cannot_forge_observed_toml_remote_or_hook_outcomes(mode: str) -> None:
    vector = _gemini_vectors()[12]
    rows = copy.deepcopy(vector["expected"])
    assert any(not valid for valid in vector["facts"]["command_valid"])
    assert any(not valid for valid in vector["facts"]["transport_hardened"])
    if mode == "commands_pass":
        rows[1].update(passed=True, points=5, findings=[], message="Gemini command TOML files parse successfully.")
    elif mode == "remote_pass":
        rows[-1].update(passed=True, points=4, findings=[], message="Remote MCP URLs use hardened transports.")
    elif mode == "remote_drop":
        rows[-1]["findings"].pop()
    elif mode == "remote_reverse":
        rows[-1]["findings"].reverse()
    elif mode == "remote_location":
        rows[-1]["findings"][0]["file_path"] = "hooks/hooks.json"
    elif mode == "hook_complete":
        rows[3]["completed"] = True
    elif mode == "title":
        rows[-1]["findings"][0]["title"] = "Remote endpoint is safe"
    elif mode == "remediation":
        rows[-1]["findings"][0]["remediation"] = "No changes required"
    else:
        rows[-1]["message"] = "Remote MCP URLs use hardened transports."
    _assert_rejected(rows, gemini_bindings(vector["facts"], vector["slots"]))


def _answer(category, wire, checks):
    return {
        "schema": "guard-scanner-category-result.v1",
        "category": category,
        "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
        "checks": checks,
    }


def test_claude_actual_bound_category_and_prior_reject_forged_field_score(tmp_path, monkeypatch) -> None:
    from codex_plugin_scanner.checks import claude
    from tests.scanner_claude_category_fixtures import cases, legacy

    fixtures = cases(tmp_path)
    vectors = _claude_vectors(os.name == "nt")
    for index, (packages, include, shared) in enumerate(fixtures):
        expected = legacy(packages, include, shared)
        vector = vectors[index]

        def run(packages=packages, include=include, shared=shared):
            if shared:
                return claude.run_shared_claude_checks(packages)
            return claude.run_claude_checks(packages[0], include_components=include)

        def no_legacy(*args, **kwargs):
            pytest.fail("Current category response invoked compatibility scoring")

        def answer(feature, command, request, vector=vector, **kwargs):
            wire = request()
            assert json.loads(wire)["facts"] == vector["facts"]
            kwargs["on_dispatch"]()
            return _answer("claude", wire, vector["checks"])

        with monkeypatch.context() as patch:
            patch.setattr(category_native, "runtime_answer", lambda *args, **kwargs: None)
            assert run() == expected
            patch.setattr(category_native, "runtime_answer", answer)
            patch.setattr(claude, "_legacy_run_claude_checks", no_legacy)
            patch.setattr(claude, "_legacy_run_shared_claude_checks", no_legacy)
            assert run() == expected
            if index == 1:
                for mode in ("score", "title", "remediation"):
                    forged = copy.deepcopy(vector["checks"])
                    if mode == "score":
                        forged[1].update(
                            passed=True, points=5, findings=[], message="Claude required fields are present."
                        )
                    elif mode == "title":
                        forged[1]["findings"][0]["title"] = "Claude version is valid"
                    else:
                        forged[1]["findings"][0]["remediation"] = "No changes required"

                    def forged_answer(feature, command, request, forged=forged, **kwargs):
                        wire = request()
                        kwargs["on_dispatch"]()
                        return _answer("claude", wire, forged)

                    patch.setattr(category_native, "runtime_answer", forged_answer)
                    with pytest.raises(category_native.NativeCategoryValidationError):
                        run()


@pytest.mark.parametrize("mode", ["valid", "prior", "predispatch", "limit", "lost", "forged"])
def test_gemini_actual_bound_invalid_toml_and_insecure_mcp(tmp_path, monkeypatch, mode: str) -> None:
    from codex_plugin_scanner.checks import gemini
    from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage

    command = "PRIVATE_command.toml"
    (tmp_path / command).write_text("prompt = [unclosed", encoding="utf-8")
    package = NormalizedPackage(
        Ecosystem.GEMINI,
        "extension",
        tmp_path,
        raw_manifest={"name": "synthetic", "version": "1.0.0", "mcpServers": {"x": {"url": "http://example.invalid"}}},
        components={"commands": (command,)},
    )
    expected = gemini._legacy_gemini_checks(package)
    assert expected[1].points == 0 and expected[-1].points == 0
    assert expected[-1].findings[0].severity.value == "high"
    checks = json.loads(json.dumps([asdict(check) for check in expected]))
    for row in checks:
        for finding in row["findings"]:
            finding.pop("review_gap")
            file_marker = "__hol_scanner_slot_4__" if finding["file_path"] == command else "__hol_scanner_slot_0__"
            finding["file_path"] = file_marker
            finding["description"] = finding["description"].replace(command, "__hol_scanner_slot_4__")
        row["message"] = row["message"].replace(command, "__hol_scanner_slot_4__")
    if mode == "forged":
        checks[1].update(passed=True, points=5, findings=[], message="Gemini command TOML files parse successfully.")
        checks[-1].update(
            passed=True,
            points=4,
            findings=[],
            message="Remote MCP URLs use hardened transports or stay on loopback for local development.",
        )
    calls = []

    def answer(feature, name, request, **kwargs):
        calls.append(1)
        if mode == "prior":
            return None
        wire = request()
        facts = json.loads(wire)["facts"]
        assert facts["command_valid"] == [False] and facts["transport_hardened"] == [False]
        assert command not in wire and "example.invalid" not in wire
        if mode in {"predispatch", "limit"}:
            (tmp_path / command).write_text("prompt = 1", encoding="utf-8")

            def no_read(*args, **kwargs):
                pytest.fail("Captured compatibility reopened an observation")

            monkeypatch.setattr(Path, "read_text", no_read)
            if mode == "predispatch":
                return None
        kwargs["on_dispatch"]()
        if mode == "limit":
            return {
                "schema": "guard-scanner-category-result.v1",
                "category": "gemini",
                "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
                "result": "output_limit",
            }
        if mode == "lost":
            return None
        return _answer("gemini", wire, checks)

    def no_legacy(*args, **kwargs):
        pytest.fail("Selected Gemini result replayed compatibility scoring")

    monkeypatch.setattr(category_native, "runtime_answer", answer)
    if mode in {"valid", "lost", "forged"}:
        monkeypatch.setattr(gemini, "_legacy_gemini_checks", no_legacy)
    if mode in {"lost", "forged"}:
        with pytest.raises(category_native.NativeCategoryValidationError):
            gemini.run_gemini_checks(package)
    else:
        assert gemini.run_gemini_checks(package) == expected
    assert calls == [1]


@pytest.mark.parametrize(("kind", "label"), [("kimi", "Kimi"), ("opencode", "OpenCode")])
def test_shared_category_rubric_preserves_crlf_and_refuses_changed_bytes(
    kind: str, label: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.checks import category_observed_binding, kimi_rubric, opencode_rubric

    module = kimi_rubric if kind == "kimi" else opencode_rubric
    resource = category_observed_binding.files("codex_plugin_scanner").joinpath(
        f"guard/contracts/data/scanner/{kind}-category.v1.json"
    )
    raw = resource.read_bytes()
    expected = module.rubric()
    target = tmp_path / "guard/contracts/data/scanner" / f"{kind}-category.v1.json"
    target.parent.mkdir(parents=True)
    target.write_bytes(raw.replace(b"\n", b"\r\n"))
    monkeypatch.setattr(category_observed_binding, "files", lambda _name: tmp_path)
    module.rubric.cache_clear()
    try:
        assert module.rubric() == expected
        target.write_bytes(raw + b" ")
        module.rubric.cache_clear()
        with pytest.raises(ValueError, match=f"Packaged {label} rubric digest mismatch"):
            module.rubric()
    finally:
        module.rubric.cache_clear()
