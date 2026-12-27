"""Jobs split into parallel parts still run every check they ran as one."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from scripts.ci.verify_extension_builder_install import DISCOVERY_SHARDS
from tests.support.ci_workflow import load_ci_workflow

ROOT = Path(__file__).resolve().parents[1]


def test_linux_discovery_runs_every_probe_once() -> None:
    job = load_ci_workflow()["jobs"]["linux-installed-discovery"]
    entries = job["strategy"]["matrix"]["discovery-shards"]
    assert job["strategy"] == {"fail-fast": False, "matrix": {"discovery-shards": entries}}
    assert Counter(shard for entry in entries for shard in entry.split()) == Counter(DISCOVERY_SHARDS.keys())
    steps = {step["name"]: step for step in job["steps"] if "name" in step}
    probe = steps["Check installed CLI discovery and snapshot replay"]
    assert "if" not in probe
    assert probe["env"] == {"DISCOVERY_SHARDS": "${{ matrix.discovery-shards }}"}
    assert "for shard in $DISCOVERY_SHARDS; do" in probe["run"]
    # The rest needs the evidence of the mcp probes, so it runs beside them.
    assert "mcp" in entries
    limited = [name for name, step in steps.items() if "matrix." in step.get("if", "")]
    assert limited == [
        "Check universal MCP compatibility",
        "Check Desktop bootstrap projection on the installed native wheel",
    ]
    assert {steps[name]["if"] for name in limited} == {"matrix.discovery-shards == 'mcp'"}
    assert "guard-extension-discovery-mcp.json" in steps[limited[0]]["run"]
    assert [step.get("id") for step in job["steps"] if "continue-on-error" in step] == ["checkout"]


def test_dashboard_parts_cover_every_project_and_installed_check() -> None:
    job = load_ci_workflow()["jobs"]["dashboard-integration"]
    parts = job["strategy"]["matrix"]["part"]
    config = (ROOT / "dashboard" / "playwright.integration.config.ts").read_text(encoding="utf-8")
    projects = re.findall(r'name: "([a-z]+)"', config)
    assert sorted(parts) == sorted(["installed", *projects])
    assert job["strategy"] == {"fail-fast": False, "matrix": {"part": parts}}
    suite = next(step for step in job["steps"] if "test:e2e:integration" in step.get("run", ""))
    assert suite["if"] == "matrix.part != 'installed'"
    assert suite["env"] == {"PROJECT": "${{ matrix.part }}"}
    assert '--project="$PROJECT" --no-deps' in suite["run"]
    # Every other step runs everywhere, for the browser parts or for the installed one.
    installed = "matrix.part == 'installed'"
    browser = "matrix.part != 'installed'"
    again = "steps.checkout.outcome == 'failure'"
    assert {step.get("if") for step in job["steps"]} == {None, installed, browser, f"failure() && {browser}", again}
    checks = [step for step in job["steps"] if "scripts/ci/" in step.get("run", "")]
    assert len(checks) >= 13
    assert {step.get("if") for step in checks} <= {None, installed}
    assert [step.get("id") for step in job["steps"] if "continue-on-error" in step] == ["checkout"]
