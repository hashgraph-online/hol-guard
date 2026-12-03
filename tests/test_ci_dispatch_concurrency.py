"""Manual cache warmers must survive unrelated main pushes."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]

# Keep this contract in the CI-test lane so its validation follows the same
# planner classification as the workflow behavior it protects.


def test_manual_dispatches_have_ref_scoped_queue_separate_from_pushes() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    group = workflow["concurrency"]["group"]
    assert "github.event_name == 'workflow_dispatch'" in group
    assert "format('dispatch-{0}', github.ref)" in group
    assert "github.event.pull_request.number || github.ref" in group


def test_ci_contract_plan_has_a_required_focused_test_provider() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    job = workflow["jobs"]["ci-contract-tests"]
    required = workflow["jobs"]["required"]["needs"]
    assert "ci-contract-tests" in required
    assert "needs.plan.outputs.platform_required == 'false'" in job["if"]
    assert "tests/test_ci_*.py" in job["steps"][-1]["run"]
    assert "git diff -z --name-only" in job["steps"][-1]["run"]
    assert job["timeout-minutes"] == 8
