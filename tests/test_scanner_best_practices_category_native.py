"""Selected best-practices projection preserves historical outcomes and exact local bindings."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path

import pytest

from codex_plugin_scanner.checks import best_practices, category_native
from codex_plugin_scanner.checks.best_practice_observations import observe
from codex_plugin_scanner.checks.best_practice_rubric import materialize, wire


def _sample(root: Path) -> None:
    manifest = root / ".codex-plugin/plugin.json"
    manifest.parent.mkdir()
    manifest.write_text('{"skills":"./skills"}', encoding="utf-8")
    skill = root / "skills/private-a/SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("private body", encoding="utf-8")
    (root / ".env").touch()


def _reply(captured, labels, request):
    """Build synthetic selected-wire fixture from the local expected row identities."""
    rows = json.loads(json.dumps([dataclasses.asdict(materialize(row)) for row in captured]))

    def render(text):
        for index, label in sorted(enumerate(labels), key=lambda item: -len(item[1])):
            text = text.replace(label, f"__hol_scanner_slot_{index}__")
        return text

    for row in rows:
        # Only native dynamic fields are substituted, not fixed title/name text.
        if row["name"] in ("Skills directory exists if declared", "SKILL.md frontmatter"):
            row["message"] = render(row["message"])
        elif row["name"] == "No .env files committed" and row["findings"]:
            prefix, paths = row["message"].split(": ", 1)
            row["message"] = prefix + ": " + render(paths)
        for finding in row["findings"]:
            finding.pop("review_gap")
            if finding["rule_id"] in ("SKILL_FRONTMATTER_INVALID", "ENV_FILE_COMMITTED"):
                finding["description"] = render(finding["description"])
            finding["file_path"] = render(finding["file_path"])
    return {
        "schema": "guard-scanner-category-result.v1",
        "category": "best-practices",
        "request_sha256": hashlib.sha256(request.encode("ascii")).hexdigest(),
        "checks": rows,
    }


@pytest.mark.parametrize(
    "mode",
    [
        "prior",
        "selected",
        "selected_finding_free",
        "bounded",
        "output_limit",
        "predispatch",
        "lost",
        "wrong_digest",
        "wrong_score",
        "wrong_message",
        "wrong_title",
        "wrong_remediation",
        "wrong_path",
        "wrong_complete",
        "wrong_applicable",
        "wrong_finding_order",
        "wrong_passed",
    ],
)
def test_best_practices_bound_selected_route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    _sample(tmp_path)
    if mode == "selected_finding_free":
        (tmp_path / ".codex-plugin/plugin.json").write_text('{"skills":true}', encoding="utf-8")
    captured = observe(tmp_path)
    expected = tuple(materialize(row) for row in captured)
    facts, labels = wire(captured)
    calls = []
    observations = []

    def capture(root):
        observations.append(root)
        return observe(root)

    monkeypatch.setattr(best_practices, "observe", capture)
    if mode == "bounded":
        monkeypatch.setattr(category_native, "_MAX_SLOTS", 0)

    # Add a separate second issue for ordering mutation, in an already-observed fixture.
    if mode == "wrong_finding_order":
        second = tmp_path / "skills/private-b/SKILL.md"
        second.parent.mkdir()
        second.write_text("private", encoding="utf-8")
        captured = observe(tmp_path)
        expected = tuple(materialize(row) for row in captured)
        facts, labels = wire(captured)

    def transport(feature, command, prepare, **options):
        calls.append(feature)
        assert feature == "native-scanner-best-practices-category-v1"
        assert command == "scanner-category-validation"
        assert options["reject_duplicate_reply_keys"]
        if mode == "prior":
            return None
        request = prepare()
        if mode == "bounded":
            assert request is None
            return None
        assert isinstance(request, str)
        envelope = json.loads(request)
        assert envelope["facts"] == facts and envelope["slot_count"] == len(labels)
        for private in ("private-a", "private body", "README.md", ".env", str(tmp_path)):
            assert private not in request
        if mode == "predispatch":
            return None
        options["on_dispatch"]()
        if mode == "lost":
            return None
        reply = _reply(captured, labels, request)
        if mode == "output_limit":
            reply.pop("checks")
            return {**reply, "result": "output_limit"}
        checks = reply["checks"]
        if mode == "wrong_digest":
            reply["request_sha256"] = "0" * 64
        elif mode == "wrong_score":
            checks[0]["points"] = 3
        elif mode == "wrong_message":
            checks[1]["message"] = "false display"
        elif mode == "wrong_title":
            checks[2]["findings"][0]["title"] = "false title"
        elif mode == "wrong_remediation":
            checks[2]["findings"][0]["remediation"] = "false remediation"
        elif mode == "wrong_path":
            checks[2]["findings"][0]["file_path"] = "__hol_scanner_slot_0__"
        elif mode == "wrong_complete":
            checks[2]["completed"] = False
        elif mode == "wrong_applicable":
            checks[1]["applicable"] = False
        elif mode == "wrong_finding_order":
            checks[2]["findings"].reverse()
        elif mode == "wrong_passed":
            checks[1].update(passed=False, points=0)
        return reply

    monkeypatch.setattr(category_native, "runtime_answer", transport)
    if mode not in ("prior", "bounded", "output_limit"):

        def no_legacy(*args, **kwargs):
            pytest.fail("Selected best-practices category attempted compatibility fallback")

        monkeypatch.setattr(best_practices, "materialize", no_legacy)
    if mode in ("prior", "selected", "selected_finding_free", "bounded", "output_limit"):
        assert best_practices.run_best_practice_checks(tmp_path) == expected
    else:
        with pytest.raises(category_native.NativeCategoryValidationError):
            best_practices.run_best_practice_checks(tmp_path)
    assert calls == ["native-scanner-best-practices-category-v1"]
    assert observations == [tmp_path]


@pytest.mark.parametrize("skills", [True, 17, {"path": "./skills"}, ["./skills"]])
def test_prior_runtime_finding_free_failure_keeps_zero_points(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, skills: object
) -> None:
    _sample(tmp_path)
    (tmp_path / ".codex-plugin/plugin.json").write_text(json.dumps({"skills": skills}), encoding="utf-8")
    monkeypatch.setattr(category_native, "runtime_answer", lambda *args, **kwargs: None)
    result = best_practices.run_best_practice_checks(tmp_path)[1]
    assert result.name == "Skills directory exists if declared"
    assert result.passed is False
    assert result.points == 0
    assert result.max_points == 3
    assert result.applicable and result.completed
    assert not result.findings


@pytest.mark.parametrize("skills", [False, 0, {}, []])
def test_prior_runtime_empty_skills_remains_inapplicable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, skills: object
) -> None:
    _sample(tmp_path)
    (tmp_path / ".codex-plugin/plugin.json").write_text(json.dumps({"skills": skills}), encoding="utf-8")
    monkeypatch.setattr(category_native, "runtime_answer", lambda *args, **kwargs: None)
    result = best_practices.run_best_practice_checks(tmp_path)[1]
    assert result.passed and result.completed
    assert not result.applicable
    assert result.points == result.max_points == 0
    assert not result.findings


def test_best_practices_historical_category_digest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.scanner_best_practices_category_vectors import category_digest

    monkeypatch.setattr(category_native, "runtime_answer", lambda *args, **kwargs: None)
    # Frozen from the original implementation at 5156d29b before the port.
    assert category_digest(tmp_path, best_practices.run_best_practice_checks) == (
        448,
        "463b1aa28493681df6f23838c3eb3a185ab39ac1b2f1e97cf06b403503cdc4d3",
    )


@pytest.mark.parametrize("mode", ["valid", "duplicate_digest", "duplicate_passed", "duplicate_finding", "deep"])
def test_best_practices_rejects_ambiguous_native_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_runtime

    _sample(tmp_path)
    captured = observe(tmp_path)
    expected = tuple(materialize(row) for row in captured)
    _, labels = wire(captured)
    binary = tmp_path / "synthetic-runtime"
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        lambda **kwargs: SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=binary),
            capabilities=SimpleNamespace(features=("native-scanner-best-practices-category-v1",)),
        ),
    )
    calls = []

    def process(path, args, **kwargs):
        assert path == binary and args == ("scanner-category-validation", "--stdin")
        calls.append(args)
        reply = json.dumps(_reply(captured, labels, kwargs["input_text"]), separators=(",", ":"))
        if mode == "duplicate_digest":
            return reply.replace('"request_sha256":', '"request_sha256":"wrong","request_sha256":', 1)
        if mode == "duplicate_passed":
            return reply.replace('"passed":false', '"passed":true,"passed":false', 1)
        if mode == "duplicate_finding":
            return reply.replace('"rule_id":"README_MISSING"', '"rule_id":"wrong","rule_id":"README_MISSING"', 1)
        if mode == "deep":
            return '{"extra":' + "[" * 1800 + "null" + "]" * 1800 + "}"
        return reply

    def no_legacy(*args, **kwargs):
        pytest.fail("Untrusted selected reply must not fallback")

    monkeypatch.setattr(native_runtime, "_run_native_process", process)
    monkeypatch.setattr(best_practices, "materialize", no_legacy)
    if mode == "valid":
        assert best_practices.run_best_practice_checks(tmp_path) == expected
    else:
        with pytest.raises(category_native.NativeCategoryValidationError):
            best_practices.run_best_practice_checks(tmp_path)
    assert calls == [("scanner-category-validation", "--stdin")]
