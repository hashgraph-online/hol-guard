"""OpenCode owns complete ordered category projection from finite local observations."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path

import pytest

from codex_plugin_scanner.checks import category_native, opencode
from codex_plugin_scanner.checks.opencode_observations import observe
from codex_plugin_scanner.checks.opencode_rubric import materialize, wire
from codex_plugin_scanner.ecosystems.opencode import OpenCodePackage
from codex_plugin_scanner.ecosystems.types import Ecosystem


def _sample(root: Path) -> OpenCodePackage:
    (root / "__hol_scanner_slot_0__.md").write_text("missing frontmatter", encoding="utf-8")
    return OpenCodePackage(
        Ecosystem.OPENCODE,
        "workspace",
        root,
        manifest_path=root / "opencode.json",
        raw_manifest={
            "plugin": ["./PRIVATE-missing", "/PRIVATE-private", "../PRIVATE-escape"],
            "mcp": [],
        },
        components={"commands": ("__hol_scanner_slot_0__.md",)},
    )


@pytest.mark.parametrize(
    "mode",
    [
        "prior",
        "current",
        "bound",
        "output_limit",
        "predispatch",
        "lost",
        "forged",
        "wrong_title",
        "wrong_message",
        "wrong_remediation",
        "wrong_path",
        "wrong_order",
        "wrong_hash",
    ],
)
def test_complete_opencode_category_uses_bound_observations(tmp_path: Path, monkeypatch, mode: str) -> None:
    package = _sample(tmp_path)
    captured = observe(package)
    expected = tuple(materialize(row) for row in captured)
    facts, labels = wire(captured)
    calls = []
    observations = []

    def observe_once(value):
        observations.append(value)
        return observe(value)

    monkeypatch.setattr(opencode, "observe", observe_once)
    if mode == "bound":
        monkeypatch.setattr(category_native, "_MAX_SLOTS", 1)

    def transport(feature, command, build, **options):
        calls.append(feature)
        assert feature == "native-scanner-opencode-category-v1"
        assert command == "scanner-category-validation"
        assert options["bounded_input"]
        if mode == "prior":
            return None
        request = build()
        if mode == "bound":
            assert request is None
            return None
        assert isinstance(request, str)
        envelope = json.loads(request)
        assert envelope["facts"] == facts and envelope["slot_count"] == len(labels)
        assert "PRIVATE" not in request and str(tmp_path) not in request and "opencode.json" not in request
        if mode == "predispatch":
            return None
        options["on_dispatch"]()
        if mode == "lost":
            return None
        header = {
            "schema": "guard-scanner-category-result.v1",
            "category": "opencode",
            "request_sha256": hashlib.sha256(request.encode("ascii")).hexdigest(),
        }
        if mode == "output_limit":
            return {**header, "result": "output_limit"}

        def slot(label: str | None) -> str | None:
            return None if label is None else f"__hol_scanner_slot_{labels.index(label)}__"

        redacted = tuple(
            dataclasses.replace(
                row,
                label=slot(row.label),
                issues=tuple(
                    dataclasses.replace(issue, path=slot(issue.path), value=slot(issue.value)) for issue in row.issues
                ),
            )
            for row in captured
        )
        checks = [dataclasses.asdict(materialize(row)) for row in redacted]
        checks = json.loads(json.dumps(checks))
        for check in checks:
            for finding in check["findings"]:
                finding.pop("review_gap")
        if mode == "forged":
            checks[1].update(passed=True, points=4, findings=[])
        elif mode == "wrong_title":
            checks[1]["findings"][0]["title"] = "Synthetic false title"
        elif mode == "wrong_message":
            checks[1]["message"] = "Synthetic false message"
        elif mode == "wrong_remediation":
            checks[1]["findings"][0]["remediation"] = "Synthetic false remediation"
        elif mode == "wrong_path":
            checks[1]["findings"][0]["file_path"] = "__hol_scanner_slot_1__"
        elif mode == "wrong_order":
            checks[1]["findings"].reverse()
        elif mode == "wrong_hash":
            header["request_sha256"] = "0" * 64
        return {**header, "checks": checks}

    monkeypatch.setattr(category_native, "runtime_answer", transport)
    if mode in {"prior", "current", "bound", "output_limit"}:
        assert opencode.run_opencode_checks(package) == expected
    else:
        with pytest.raises(category_native.NativeCategoryValidationError):
            opencode.run_opencode_checks(package)
    assert observations == [package] and len(calls) == 1


def test_invalid_utf8_observation_keeps_original_error_before_dispatch(tmp_path: Path, monkeypatch) -> None:
    package = _sample(tmp_path)
    (tmp_path / "__hol_scanner_slot_0__.md").write_bytes(b"\xff")

    def transport(_feature, _command, build, **_options):
        build()
        pytest.fail("Failed host observation must not dispatch")

    monkeypatch.setattr(category_native, "runtime_answer", transport)
    with pytest.raises(UnicodeDecodeError):
        opencode.run_opencode_checks(package)
