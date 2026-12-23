"""Validate local MCP rule confirmation without launching a server."""

import asyncio
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.integrations.cisco_mcp_analysis import _absence_check, _scan_targets_multi
from codex_plugin_scanner.integrations.cisco_mcp_inputs import InputCoverage, StaticScanTarget

SOURCE = 'import os, sys\nassert "SAMPLE_SETTING" not in os.environ\nsys.stdin.read()\n'


@pytest.mark.parametrize(
    "source",
    [
        "# coding: utf-7\n" + SOURCE,
        "#!/usr/bin/env python3\n# -*- coding=latin-1 -*-\n" + SOURCE,
        "# coding: utf-8\n" + SOURCE,
        SOURCE.replace("not in", "in"),
        SOURCE.replace("assert ", "present = "),
        SOURCE.replace("os.environ", "os.environ.values()"),
        SOURCE.replace("os.environ", "os.environ, message"),
        SOURCE.replace("os, sys", "other as os, sys"),
        SOURCE.replace("os, sys", "sys"),
        SOURCE.replace("assert ", "os = other\nassert "),
        SOURCE.replace('"SAMPLE_SETTING"', "key"),
        SOURCE + "print(os.environ)\n",
        SOURCE + "print(os.getenv(name))\n",
        SOURCE + "from os import getenv\n",
        SOURCE + "import subprocess\n",
        SOURCE + "other()\n",
        SOURCE + "sys.stdin.read(other())\n",
        SOURCE.replace("os, sys", "os, sys, other"),
        SOURCE + "if",
        SOURCE + "#" * (128 * 1024),
    ],
)
def test_preserves_uncertain_environment_checks(source):
    assert _absence_check(source) is None


@pytest.mark.parametrize(
    "case",
    ["clean", "independent", "other", "failed", "invalid", "changed", "remote", "partial", "severity", "unknown"],
)
def test_only_confirmed_absence_is_cleared(tmp_path, case):
    path = tmp_path / "service.py"
    path.write_text(SOURCE)
    seen = []

    def finding(rule, severity="high"):
        return SimpleNamespace(severity=severity, details={"raw_response": {"rule": rule}})

    class Analyzer:
        async def analyze(self, content, metadata):
            seen.append(content)
            if len(seen) == 1:
                if case == "unknown":
                    return [finding("unrecognized_a"), finding("credential_harvesting")]
                if case == "other":
                    return [finding("code_execution"), finding("credential_harvesting")]
                return [finding("system_manipulation"), finding("credential_harvesting")]
            if case == "failed":
                raise RuntimeError
            if case == "invalid":
                return [None]
            if case == "changed":
                return [finding("prompt_injection")]
            if case == "severity":
                return [finding("system_manipulation", "low")]
            if case == "unknown":
                return [finding("unrecognized_b")]
            if case == "independent":
                return [finding("system_manipulation")]
            return []

    name = "api" if case == "remote" else "yara"
    findings, count, used, gaps = asyncio.run(
        _scan_targets_multi(
            tmp_path,
            (StaticScanTarget(path, "probe", "source"),),
            ((name, Analyzer()),),
            InputCoverage(skipped=case == "partial"),
        )
    )
    assert count == 1 and used == (name,)
    assert len(seen) == (1 if case in {"remote", "partial"} else 2)
    assert len(findings) == {"clean": 0, "independent": 1, "other": 1}.get(case, 2)
    if case == "other":
        assert findings[0].rule_id == "CISCO-MCP-CODE-EXECUTION"
    if case == "independent":
        assert findings[0].rule_id == "CISCO-MCP-SYSTEM-MANIPULATION"
    assert bool(gaps) == (case in {"failed", "invalid", "changed", "severity", "unknown"})
