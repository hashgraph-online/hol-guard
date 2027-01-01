"""Kimi category preserves local observations and strictly binds native presentation."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path

import pytest

from codex_plugin_scanner.checks import category_native, kimi
from codex_plugin_scanner.checks.kimi_observations import (
    observe_declared_paths,
    observe_manifest,
    observe_manifest_shapes,
    observe_mcp_servers,
)
from codex_plugin_scanner.checks.kimi_rubric import materialize, wire
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage


def _sample(root: Path) -> NormalizedPackage:
    return NormalizedPackage(
        Ecosystem.KIMI,
        "plugin",
        root,
        manifest_path=root / "kimi.plugin.json",
        raw_manifest={
            "name": "example",
            "version": "1.2.3",
            "skills": ["./PRIVATE-missing", "./__hol_scanner_slot_0__"],
            "sessionStart": {"skill": 0},
            "mcpServers": {
                "PRIVATE-server": {"url": "http://example.invalid", "args": ["./PRIVATE-missing"]},
            },
        },
    )


@pytest.mark.parametrize(
    "mode",
    [
        "previous",
        "selected",
        "bound",
        "output_limit",
        "predispatch",
        "lost",
        "wrong_hash",
        "wrong_title",
        "wrong_message",
        "wrong_description",
        "wrong_remediation",
        "wrong_path",
        "wrong_order",
        "forged",
    ],
)
def test_kimi_category_uses_exact_observations(tmp_path: Path, monkeypatch, mode: str) -> None:
    package = _sample(tmp_path)
    captured = tuple(
        f(package) for f in (observe_manifest, observe_declared_paths, observe_manifest_shapes, observe_mcp_servers)
    )
    expected = tuple(materialize(row) for row in captured)
    facts, labels = wire(captured)
    calls = []
    observations = []
    original = kimi.observe_declared_paths

    def observe_once(value):
        observations.append(value)
        return original(value)

    monkeypatch.setattr(kimi, "observe_declared_paths", observe_once)
    if mode == "bound":
        monkeypatch.setattr(category_native, "_MAX_SLOTS", 1)

    def transport(feature, command, build, **options):
        calls.append(feature)
        assert feature == "native-scanner-kimi-category-v1"
        assert command == "scanner-category-validation"
        assert options["bounded_input"]
        if mode == "previous":
            return None
        request = build()
        if mode == "bound":
            assert request is None
            return None
        assert isinstance(request, str)
        envelope = json.loads(request)
        assert envelope["facts"] == facts and envelope["slot_count"] == len(labels)
        assert "PRIVATE" not in request and str(tmp_path) not in request
        assert "example.invalid" not in request and "kimi.plugin.json" not in request
        if mode == "predispatch":
            return None
        options["on_dispatch"]()
        if mode == "lost":
            return None

        header = {
            "schema": "guard-scanner-category-result.v1",
            "category": "kimi",
            "request_sha256": hashlib.sha256(request.encode("ascii")).hexdigest(),
        }
        if mode == "output_limit":
            return {**header, "result": "output_limit"}

        def slot(label: str) -> str:
            return f"__hol_scanner_slot_{labels.index(label)}__"

        redacted = tuple(
            dataclasses.replace(
                row,
                label=slot(row.label),
                issues=tuple(
                    dataclasses.replace(issue, arguments=tuple(slot(arg) for arg in issue.arguments))
                    for issue in row.issues
                ),
            )
            for row in captured
        )
        checks = json.loads(json.dumps([dataclasses.asdict(materialize(row)) for row in redacted]))
        for check in checks:
            for finding in check["findings"]:
                finding.pop("review_gap")
        if mode == "wrong_hash":
            header["request_sha256"] = "0" * 64
        elif mode == "wrong_order":
            checks[1]["findings"].reverse()
        elif mode == "forged":
            checks[1].update(passed=True, points=5, findings=[])
        elif mode == "wrong_message":
            checks[1]["message"] = "Synthetic false message"
        elif mode == "wrong_path":
            checks[1]["findings"][0]["file_path"] = "__hol_scanner_slot_1__"
        elif mode.startswith("wrong_"):
            checks[1]["findings"][0][mode.removeprefix("wrong_")] = "Synthetic false text"
        return {**header, "checks": checks}

    monkeypatch.setattr(category_native, "runtime_answer", transport)
    if mode in {"previous", "selected", "bound", "output_limit"}:
        assert kimi._category_checks(package) == expected
    else:
        with pytest.raises(category_native.NativeCategoryValidationError):
            kimi._category_checks(package)
    assert observations == [package] and len(calls) == 1


def test_bad_url_keeps_original_exception_before_dispatch(tmp_path: Path, monkeypatch) -> None:
    package = dataclasses.replace(
        _sample(tmp_path), raw_manifest={"name": "example", "mcpServers": {"example": {"url": "http://[invalid"}}}
    )

    def transport(_feature, _command, build, **_options):
        build()
        pytest.fail("Malformed local observation must not dispatch")

    monkeypatch.setattr(category_native, "runtime_answer", transport)
    with pytest.raises(ValueError, match="Invalid IPv6 URL"):
        kimi._category_checks(package)
