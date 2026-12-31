"""Exercise packaged Cisco scoring on current and supported prior runtimes."""

from __future__ import annotations

import json
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.checks import cisco_security_projection as projection
from codex_plugin_scanner.checks.mcp_security import McpSecurityContext, run_mcp_security_checks
from codex_plugin_scanner.checks.skill_security import SkillSecurityContext, run_skill_security_checks
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.models import ScanOptions
from tests.test_cisco_security_native_projection import summary_for


def assert_installed_cisco_security(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wheel: Path, selected_binary: Path
) -> None:
    installed = Path(codex_plugin_scanner.__file__).resolve().parent
    with ZipFile(wheel) as archive:
        for relative in ("checks/cisco_security_projection.py", "checks/skill_security.py", "checks/mcp_security.py"):
            assert (installed / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
    status = native_runtime.native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert status.identity.path.resolve() == selected_binary
    assert (projection.FEATURE in status.capabilities.features) == (kind == "current")
    options = ScanOptions(cisco_skill_scan="on", cisco_mcp_scan="on")
    skill = SkillSecurityContext(summary=summary_for("skill"))
    mcp = McpSecurityContext(summary=summary_for("mcp"), target_present=True)

    def run():
        return run_skill_security_checks(tmp_path, options, skill), run_mcp_security_checks(tmp_path, options, mcp)

    with monkeypatch.context() as prior:
        prior.setattr(projection, "runtime_answer", lambda *_a, **_k: None)
        expected = run()
    assert not expected[0][1].completed and not expected[1][1].completed
    assert len(expected[0][1].findings) == 3 and len(expected[1][1].findings) == 4
    original = native_runtime._run_native_process
    calls = []

    def observe(path, args, **kwargs):
        if args == (projection.COMMAND, "--stdin"):
            assert Path(path).resolve() == selected_binary
            wire = kwargs["input_text"]
            assert "PRIVATE" not in wire and str(tmp_path) not in wire
            calls.append(json.loads(wire)["facts"]["kind"])
        return original(path, args, **kwargs)

    with monkeypatch.context() as selected:
        selected.setattr(native_runtime, "_run_native_process", observe)
        assert run() == expected
    assert calls == (["skill", "mcp"] if kind == "current" else [])
