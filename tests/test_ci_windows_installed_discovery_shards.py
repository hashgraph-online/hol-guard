"""The Windows installed discovery matrix keeps every probe and its required result."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest
import yaml

from scripts.ci.verify_extension_builder_install import DISCOVERY_SHARDS

_ROOT = Path(__file__).resolve().parents[1]
_JOB = "windows-installed-discovery"
_EXPECTED = (
    "cli",
    "help",
    "cli-schema",
    "cli-reviewed",
    "click",
    "click-shape",
    "oclif-colon",
    "oclif-space",
    "mcp",
    "mcp-shape",
    "mcp-replay-binding",
    "large-transport",
)


@pytest.fixture
def jobs() -> dict:
    workflow = _ROOT / ".github/workflows/ci.yml"
    return yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]


def test_windows_matrix_dispatches_every_installed_probe_once(jobs: dict) -> None:
    windows = jobs[_JOB]
    matrix = windows["strategy"]["matrix"]
    shards = matrix["discovery-shard"]
    assert matrix == {"discovery-shard": shards}
    step = next(step for step in windows["steps"] if step.get("name") == "Check installed Windows discovery and replay")
    condition = step.get("if", "")
    # A lane that is not a discovery shard runs its own step instead.
    assert condition == "${{ !contains(matrix.discovery-shard, '-retirement-') }}"
    for shard in shards:
        assert ("-retirement-" in shard) == (shard not in DISCOVERY_SHARDS)
    probed = [shard for shard in shards if shard in DISCOVERY_SHARDS]
    assert Counter(probed) == Counter(DISCOVERY_SHARDS.keys())
    assert Counter(probe for shard in probed for probe in DISCOVERY_SHARDS[shard]) == Counter(_EXPECTED)
    assert DISCOVERY_SHARDS["cli-reviewed"] == ("cli-reviewed",)
    assert windows["strategy"]["fail-fast"] is False
    assert step["env"]["DISCOVERY_SHARD"] == "${{ matrix.discovery-shard }}"
    assert "--discovery-only --discovery-shard $env:DISCOVERY_SHARD" in step["run"]
    assert "continue-on-error" not in windows and "continue-on-error" not in step
    # The Desktop start check rides along with exactly one discovery shard.
    guard = re.findall(r"if \(\$env:DISCOVERY_SHARD -eq '([^']+)'\)", step["run"])
    assert len(guard) == 1 and guard[0] in probed
    assert step["run"].count("check_installed_desktop_bootstrap_projection.py") == 1


@pytest.mark.parametrize("result", ("success", "failure", "cancelled", "skipped"))
def test_full_required_aggregate_requires_windows_discovery(jobs: dict, result: str) -> None:
    required = jobs["required"]
    assert _JOB in required["needs"]
    step = next(step for step in required["steps"] if step.get("name") == "Evaluate planned required results")
    source = step["run"].removeprefix("python - <<'PY'\n").removesuffix("PY\n")
    needs = {name: {"result": "success"} for name in required["needs"]}
    needs[_JOB]["result"] = result
    env = {
        **os.environ,
        "PLAN_LANES": "full",
        "PLAN_SHARD_COUNT": "1",
        "EXPECTED_SHARDS": "1",
        "PLAN_DATA_ONLY": "false",
        "PLAN_PLATFORM_REQUIRED": "true",
        "PLAN_CONTRACT_ONLY": "false",
        "RESULTS": json.dumps(needs),
        "EVENT_NAME": "pull_request",
    }
    check = subprocess.run([sys.executable, "-I", "-c", source], env=env, capture_output=True, text=True, check=False)
    if result == "success":
        assert check.returncode == 0, check.stderr or check.stdout
    else:
        assert check.returncode == 1, check.stderr or check.stdout
        assert "required jobs did not produce an allowed result: windows-installed-discovery" in check.stdout
