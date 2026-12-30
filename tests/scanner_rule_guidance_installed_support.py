"""Exercise complete public scanner rule guidance with installed current/prior binaries."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.models import Finding, ScanResult, Severity
from codex_plugin_scanner.reporting import build_json_payload, format_markdown, format_sarif
from codex_plugin_scanner.rules import native_guidance
from codex_plugin_scanner.rules.guidance_table import guidance_table


def assert_installed_guidance(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wheel: Path, selected_binary: Path
) -> None:
    installed = Path(codex_plugin_scanner.__file__).resolve().parent
    with ZipFile(wheel) as archive:
        for relative in (
            "rules/analyzer_guidance.py",
            "rules/package_guidance.py",
            "rules/guidance_table.py",
            "rules/native_guidance.py",
            "report_finding_projection.py",
            "guard/contracts/data/scanner/rule-guidance.v1.json",
        ):
            assert (installed / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
    status = native_runtime.native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert status.identity.path.resolve() == selected_binary
    assert ("native-scanner-rule-guidance-v1" in status.capabilities.features) == (kind == "current")

    known = sorted(row["rule_id"] for row in guidance_table()["verification"])
    rows = tuple(
        Finding(
            rule,
            Severity.INFO,
            "synthetic",
            "Synthetic finding",
            "Synthetic description",
            file_path="private-synthetic.txt",
        )
        for rule in ("README_MISSING", "KIMI_MCP_TRANSPORT_INVALID", "MANIFEST_MISSING_LICENSE", "private-unknown")
    )
    scan = ScanResult(90, "A", (), "2026-01-01T00:00:00Z", str(tmp_path), findings=rows)
    now = datetime(2026, 1, 2, tzinfo=timezone.utc)

    def formats():
        return (build_json_payload(scan, now=now), format_markdown(scan), format_sarif(scan))

    with monkeypatch.context() as prior:
        prior.setattr(native_guidance, "runtime_answer", lambda *args, **kwargs: None)
        expected_all = native_guidance.project_guidance(known)
        expected = formats()
    calls = []
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args == ("scanner-rule-guidance", "--stdin"):
            assert Path(path).resolve() == selected_binary
            wire = kwargs["input_text"]
            for private in ("private-unknown", "private-synthetic", "Synthetic description", str(tmp_path)):
                assert private not in wire
            calls.append(json.loads(wire)["rules"])
        return original(path, args, **kwargs)

    def no_legacy(*args, **kwargs):
        pytest.fail("Selected native scanner guidance used the Python precedence selector")

    with monkeypatch.context() as current:
        current.setattr(native_runtime, "_run_native_process", observe)
        if kind == "current":
            current.setattr(native_guidance, "_known", no_legacy)
        assert native_guidance.project_guidance(known) == expected_all
        assert formats() == expected
    if kind == "current":
        assert (
            calls
            == [known, sorted(rule.rule_id for rule in rows[:3])] + [sorted(rule.rule_id for rule in rows[:3])] * 2
        )
    else:
        assert calls == []
