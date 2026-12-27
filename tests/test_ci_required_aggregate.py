"""Keep the consolidated required gate equivalent to its two former aggregates."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
CONFIGURED_SHARDS = str(WORKFLOW["env"]["CI_PYTEST_COVERAGE_SHARDS"])
ALWAYS_ON = {"plan", "quality"}
DATA_ONLY_PROVIDERS = {
    "native-workspace",
    "native-workspace-runtime",
    "native-command-evaluators",
    "pytest-shard-plan",
    "native-offline-previous",
    "native-offline-upgrade",
    "native-gates",
}
LANE_GATED = {
    "python-focused",
    "coverage",
    "compatibility",
    "scheduling-sensitive",
    "dashboard",
    "dashboard-integration-wheel",
    "dashboard-integration",
    "linux-installed-discovery",
    "linux-installed-doctor-reliability",
    "mcp-installed-retirement",
    "gauntlet-scripted",
    "gauntlet-box-overhead",
    "cisco-full",
    "pi-exact-continuation",
    "cross-platform",
    "windows-source-dating",
    "windows-native-runtime",
    "windows-native-tests",
    "windows-installed-wheel",
    "windows-pi-recovery",
    "windows-installed-discovery",
    "windows-shim-admin",
    "windows-packaged-daemon",
    "macos-native-runtime",
    "macos-skill-identity",
    "macos-gates",
}
CONTRACT_PROVIDERS = {"ci-contract-tests"}
PYTHON_PROVIDERS = {
    "PYTHON_FOCUSED_RESULT": "python-focused",
    "NATIVE_WORKSPACE_RESULT": "native-workspace",
    "NATIVE_RUNTIME_WORKSPACE_RESULT": "native-workspace-runtime",
    "QUALITY_RESULT": "quality",
    "NATIVE_PRODUCER_RESULT": "native-command-evaluators",
    "COVERAGE_RESULT": "coverage",
    "COMPATIBILITY_RESULT": "compatibility",
    "SCHEDULING_SENSITIVE_RESULT": "scheduling-sensitive",
}
pytestmark = pytest.mark.skipif(os.name == "nt", reason="The aggregate runs on Ubuntu with Bash")


@pytest.fixture(scope="module")
def gate() -> dict:
    return WORKFLOW["jobs"]["required"]


def _results(data_only: bool) -> dict:
    return {
        job: {"result": "skipped" if data_only and job in DATA_ONLY_PROVIDERS | LANE_GATED else "success"}
        for job in ALWAYS_ON | DATA_ONLY_PROVIDERS | LANE_GATED | CONTRACT_PROVIDERS
    }


def _passes(gate: dict, needs: dict, data_only: bool, **overrides: str) -> bool:
    env = {
        **os.environ,
        "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"],
        "RESULTS": json.dumps(needs),
        "EVENT_NAME": "pull_request",
        "PLAN_DATA_ONLY": str(data_only).lower(),
        "PLAN_LANES": "[]",
        "PLAN_SHARD_COUNT": CONFIGURED_SHARDS,
        "EXPECTED_SHARDS": CONFIGURED_SHARDS,
        **{name: needs.get(job, {}).get("result", "") for name, job in PYTHON_PROVIDERS.items()},
        **overrides,
    }
    for step in gate["steps"][:2]:
        result = subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c", step["run"]],
            env=env,
            capture_output=True,
            check=False,
            timeout=5,
        )
        if result.returncode:
            return False
    return True


def _expected_provider_result(provider: str, result: str, data_only: bool) -> bool:
    if result == "success":
        return True
    if provider == "python-focused" and result == "skipped":
        return True
    return data_only and provider in DATA_ONLY_PROVIDERS | LANE_GATED and result == "skipped"


def test_only_the_duplicate_aggregate_is_retired_and_its_step_is_literal(gate: dict) -> None:
    jobs = WORKFLOW["jobs"]
    assert "ci-python-312" not in jobs
    assert set(gate["needs"]) == ALWAYS_ON | DATA_ONLY_PROVIDERS | LANE_GATED | CONTRACT_PROVIDERS
    assert gate["name"] == "hol-guard / required" and gate["if"] == "always()"
    assert gate["permissions"] == {"contents": "read", "statuses": "read"}
    assert [step["name"] for step in gate["steps"][:3]] == [
        "Evaluate planned required results",
        "Verify Python CI dependencies",
        "Check out the merge freeze policy from the base revision",
    ]
    moved = gate["steps"][1]
    # Digest of the complete dependency verification step (name, env and run).
    assert hashlib.sha256(json.dumps(moved, sort_keys=True).encode()).hexdigest() == (
        "210570e314207ea4ec81851e313aa424d5db0be896b590d166a561f8f71b8027"
    )
    for name, job in PYTHON_PROVIDERS.items():
        assert moved["env"][name] == "${{ needs." + job + ".result }}"
    assert "if" not in moved and "continue-on-error" not in moved
    expressions = re.findall(r"needs\.([\w-]+)\.", "\n".join(moved["env"].values()))
    assert set(expressions) <= set(gate["needs"])


@pytest.mark.parametrize("data_only", [False, True], ids=["full", "data-only"])
@pytest.mark.parametrize("provider", sorted(PYTHON_PROVIDERS.values()))
@pytest.mark.parametrize(
    "result",
    ["success", "failure", "cancelled", "skipped", "", "unknown", "timed_out", "missing", "missing-result"],
)
def test_six_provider_results_match_the_former_combined_checks(
    gate: dict,
    data_only: bool,
    provider: str,
    result: str,
) -> None:
    needs = _results(data_only)
    if result == "missing":
        del needs[provider]
    else:
        needs[provider] = {} if result == "missing-result" else {"result": result}
    expected = _expected_provider_result(provider, result, data_only)
    assert _passes(gate, needs, data_only) == expected


@pytest.mark.parametrize("data_only", [False, True])
@pytest.mark.parametrize("provider", sorted(ALWAYS_ON | DATA_ONLY_PROVIDERS))
@pytest.mark.parametrize("result", ["failure", "cancelled", "skipped", "missing"])
def test_native_and_planner_failures_remain_closed(gate: dict, data_only: bool, provider: str, result: str) -> None:
    needs = _results(data_only)
    if result == "missing":
        del needs[provider]
    else:
        needs[provider]["result"] = result
    if data_only and provider in DATA_ONLY_PROVIDERS and result == "skipped":
        assert _passes(gate, needs, data_only)
    else:
        assert not _passes(gate, needs, data_only)


@pytest.mark.parametrize("count", ["", "0", "unknown", str(int(CONFIGURED_SHARDS) + 1)])
def test_full_plan_requires_the_configured_matrix_cardinality(gate: dict, count: str) -> None:
    assert not _passes(gate, _results(False), False, PLAN_SHARD_COUNT=count)


def test_pull_request_mac_gate_skip_remains_the_only_full_lane_exception(gate: dict) -> None:
    needs = _results(False)
    needs["macos-gates"]["result"] = "skipped"
    assert _passes(gate, needs, False)


def test_ci_contract_plan_allows_coverage_to_skip(gate: dict) -> None:
    needs = _results(False)
    needs["coverage"]["result"] = "skipped"
    needs["ci-contract-tests"]["result"] = "success"
    assert _passes(gate, needs, False, PLAN_PLATFORM_REQUIRED="false", PLAN_CONTRACT_ONLY="true")


def test_ci_contract_plan_requires_contract_tests(gate: dict) -> None:
    needs = _results(False)
    needs["coverage"]["result"] = "skipped"
    needs["ci-contract-tests"]["result"] = "failure"
    assert not _passes(gate, needs, False, PLAN_PLATFORM_REQUIRED="false", PLAN_CONTRACT_ONLY="true")


def test_python_plan_allows_platform_and_contract_provider_skips(gate: dict) -> None:
    needs = _results(False)
    needs["python-focused"]["result"] = "success"
    for provider in (
        "native-workspace",
        "native-workspace-runtime",
        "native-command-evaluators",
        "pytest-shard-plan",
        "native-offline-previous",
        "native-offline-upgrade",
        "native-gates",
        "coverage",
        "compatibility",
        "scheduling-sensitive",
        "cisco-full",
        "pi-exact-continuation",
        "dashboard",
        "dashboard-integration-wheel",
        "dashboard-integration",
        "linux-installed-discovery",
        "linux-installed-doctor-reliability",
        "mcp-installed-retirement",
        "gauntlet-scripted",
        "gauntlet-box-overhead",
        "ci-contract-tests",
    ):
        needs[provider]["result"] = "skipped"
    assert _passes(
        gate,
        needs,
        False,
        PLAN_PLATFORM_REQUIRED="false",
        PLAN_CONTRACT_ONLY="false",
    )


@pytest.mark.parametrize(
    "provider",
    [
        "linux-installed-discovery",
        "linux-installed-doctor-reliability",
        "windows-installed-discovery",
        "mcp-installed-retirement",
    ],
)
@pytest.mark.parametrize("result", ["skipped", "failure", "cancelled", None])
def test_full_plan_requires_installed_smokes(gate: dict, provider: str, result: str | None) -> None:
    needs = _results(False)
    if result is None:
        needs.pop(provider)
    else:
        needs[provider]["result"] = result
    assert not _passes(gate, needs, False)


@pytest.mark.parametrize(
    "provider",
    [
        "linux-installed-discovery",
        "linux-installed-doctor-reliability",
        "windows-installed-discovery",
        "mcp-installed-retirement",
    ],
)
def test_python_plan_can_skip_installed_smokes(gate: dict, provider: str) -> None:
    needs = _results(False)
    needs[provider]["result"] = "skipped"
    assert _passes(gate, needs, False, PLAN_PLATFORM_REQUIRED="false")


def test_data_only_plan_allows_python_focused_to_skip(gate: dict) -> None:
    needs = _results(True)
    needs["python-focused"]["result"] = "skipped"
    assert _passes(
        gate,
        needs,
        True,
        PLAN_PLATFORM_REQUIRED="false",
        PLAN_CONTRACT_ONLY="false",
    )


def test_ci_contract_plan_allows_optional_native_and_behavioral_jobs_to_skip(gate: dict) -> None:
    needs = _results(False)
    for provider in (
        "native-workspace",
        "native-workspace-runtime",
        "native-command-evaluators",
        "pytest-shard-plan",
        "native-offline-previous",
        "native-offline-upgrade",
        "coverage",
        "compatibility",
        "scheduling-sensitive",
        "dashboard",
        "dashboard-integration-wheel",
        "dashboard-integration",
        "linux-installed-discovery",
        "linux-installed-doctor-reliability",
        "mcp-installed-retirement",
        "gauntlet-scripted",
        "gauntlet-box-overhead",
        "cisco-full",
        "pi-exact-continuation",
    ):
        needs[provider]["result"] = "skipped"
    needs["ci-contract-tests"]["result"] = "success"
    assert _passes(
        gate,
        needs,
        False,
        PLAN_PLATFORM_REQUIRED="false",
        PLAN_CONTRACT_ONLY="true",
        PLAN_SHARD_COUNT="",
    )


@pytest.mark.parametrize("event", ["push", "merge_group", "workflow_dispatch"])
def test_a_skipped_off_pr_planner_still_allows_successful_providers(gate: dict, event: str) -> None:
    needs = _results(False)
    needs["plan"]["result"] = "skipped"
    assert _passes(gate, needs, False, EVENT_NAME=event)


@pytest.mark.parametrize(
    ("event", "cancelled", "current", "previous", "expected"),
    [
        ("push", False, "success", "success", True),
        ("pull_request", False, "success", "success", True),
        ("push", True, "success", "success", False),
        ("push", False, "failure", "success", False),
        ("push", False, "success", "failure", False),
        ("push", False, "skipped", "success", False),
        ("pull_request", False, "success", "skipped", False),
        ("pull_request", False, "cancelled", "success", False),
        ("push", False, "success", "cancelled", False),
    ],
)
def test_offline_upgrade_checks_the_direct_producers_not_the_pr_only_planner(
    event: str, cancelled: bool, current: str, previous: str, expected: bool
) -> None:
    jobs = WORKFLOW["jobs"]
    job = jobs["native-offline-upgrade"]
    producers = {"native-command-evaluators": current, "native-offline-previous": previous}
    assert set(job["needs"]) == set(producers)
    assert jobs["plan"]["if"] == "github.event_name == 'pull_request'"
    results = {"plan": "skipped" if event == "push" else "success", **producers}

    # Evaluate only the deliberately narrow conjunction used here. This
    # checks the YAML policy, not GitHub's implicit transitive scheduling.
    condition = " ".join(job["if"].split())
    assert condition.startswith("${{ ") and condition.endswith(" }}")
    status, *checks = condition[4:-3].split(" && ")
    assert status == "!cancelled()"
    matching = [re.fullmatch(r"needs\.([\w-]+)\.result == 'success'", check) for check in checks]
    assert all(matching)
    checked = [match.group(1) for match in matching if match is not None]
    assert len(checked) == len(producers) and set(checked) == set(producers)
    assert (not cancelled and all(results[name] == "success" for name in checked)) is expected


GAUNTLET_JOBS = ("gauntlet-scripted", "gauntlet-box-overhead")
REPOSITORY = "example-org/example-repo"
RELEASE_PR = {
    "PR_HEAD_REF": "release-please--branches--main",
    "PR_HEAD_REPO": REPOSITORY,
    "GITHUB_REPOSITORY": REPOSITORY,
}
NOT_A_RELEASE = {
    "ordinary-pull-request": {**RELEASE_PR, "PR_HEAD_REF": "fix/example"},
    "fork-using-the-release-name": {**RELEASE_PR, "PR_HEAD_REPO": "example-fork/example-repo"},
    "main-push": {"EVENT_NAME": "push", "PR_HEAD_REF": "", "PR_HEAD_REPO": "", "GITHUB_REPOSITORY": REPOSITORY},
}


def _with_gauntlet(result: str, *jobs: str, data_only: bool = False) -> dict:
    needs = _results(data_only)
    for job in jobs:
        needs[job]["result"] = result
    return needs


@pytest.mark.parametrize("context", NOT_A_RELEASE.values(), ids=NOT_A_RELEASE.keys())
def test_gauntlet_may_only_be_skipped_outside_a_release(gate: dict, context: dict) -> None:
    assert _passes(gate, _with_gauntlet("skipped", *GAUNTLET_JOBS), False, **context)
    for job in GAUNTLET_JOBS:
        for result in ("failure", "cancelled"):
            assert not _passes(gate, _with_gauntlet(result, job), False, **context)


@pytest.mark.parametrize("job", GAUNTLET_JOBS)
@pytest.mark.parametrize("data_only", [False, True])
def test_release_pull_request_requires_the_gauntlet_on_every_plan(gate: dict, job: str, data_only: bool) -> None:
    needs = _with_gauntlet("success", *GAUNTLET_JOBS, data_only=data_only)
    assert _passes(gate, needs, data_only, **RELEASE_PR)
    for result in ("skipped", "failure", "cancelled"):
        needs[job]["result"] = result
        assert not _passes(gate, needs, data_only, **RELEASE_PR)


def test_manual_dispatch_requires_the_gauntlet(gate: dict) -> None:
    needs = _with_gauntlet("skipped", *GAUNTLET_JOBS)
    assert not _passes(gate, needs, False, EVENT_NAME="workflow_dispatch")


def test_gauntlet_jobs_run_only_for_a_release_or_a_manual_dispatch() -> None:
    jobs = WORKFLOW["jobs"]
    assert " ".join(jobs["gauntlet-scripted"]["if"].split()) == (
        "!cancelled() && needs.dashboard-integration-wheel.result == 'success' && "
        "(github.event_name == 'workflow_dispatch' || "
        "(github.event_name == 'pull_request' && "
        "startsWith(github.event.pull_request.head.ref, 'release-please--') && "
        "github.event.pull_request.head.repo.full_name == github.repository))"
    )
    # The overhead job cannot start unless the scripted job ran and passed.
    assert "needs.gauntlet-scripted.result == 'success'" in jobs["gauntlet-box-overhead"]["if"]
    env = jobs["required"]["steps"][0]["env"]
    assert env["PR_HEAD_REF"] == "${{ github.event.pull_request.head.ref }}"
    assert env["PR_HEAD_REPO"] == "${{ github.event.pull_request.head.repo.full_name }}"
