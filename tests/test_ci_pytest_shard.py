from __future__ import annotations

import importlib.util
import os
import re
import shlex
import subprocess
from pathlib import Path

import pytest
import yaml

from scripts.ci.build_pytest_shard_plan import SANDBOX_GATE_FILES, SCHEDULING_ONLY_NODE_IDS
from tests.support.ci_workflow import expand_ci_job_actions

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "ci" / "pytest_shard.py"
STORAGE_LIVENESS_NODE = (
    "tests/test_guard_daemon_storage_liveness.py::test_locked_storage_hook_burst_fails_safe_without_stranding_daemon"
)
SPEC = importlib.util.spec_from_file_location("pytest_shard", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
pytest_shard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pytest_shard)


def test_ci_shards_cover_every_test_file_once_and_deterministically() -> None:
    expected = pytest_shard.discover_test_files(ROOT)
    shards = pytest_shard.build_test_shards(ROOT, 4)

    assert shards == pytest_shard.build_test_shards(ROOT, 4)
    assert all(shards)
    assert sorted(path for shard in shards for path in shard) == expected
    assert sum(len(shard) for shard in shards) == len(set().union(*map(set, shards)))


def _workflow_job(workflow: str, job_name: str, next_job_name: str | None) -> str:
    """Inspect the expanded steps of the requested CI job."""
    document = yaml.safe_load(workflow)
    if any(
        step.get("uses", "").startswith("./.github/actions/ci-job-") for step in document["jobs"][job_name]["steps"]
    ):
        return yaml.safe_dump(expand_ci_job_actions(document)["jobs"][job_name], sort_keys=False, width=100_000)
    section = workflow.split(f"  {job_name}:\n", maxsplit=1)[1]
    if next_job_name is not None:
        section = section.split(f"\n  {next_job_name}:", maxsplit=1)[0]
    return section


def test_ci_workflow_cancels_stale_runs_and_uses_precomputed_affinity_shards() -> None:
    """Verify CI workflow cancels stale runs and uses precomputed affinity shards."""
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    payload = expand_ci_job_actions(yaml.safe_load(workflow))
    jobs = payload["jobs"]
    workflow_env = payload.get("env", {})
    plan_action = expand_ci_job_actions(yaml.safe_load((ROOT / ".github/actions/plan-pytest/action.yml").read_text()))
    plan_steps = plan_action["runs"]["steps"]
    collector = next(step["run"] for step in plan_steps if "build_pytest_shard_plan.py" in step.get("run", ""))
    # Main queues its runs; PRs still cancel stale in-flight runs.
    assert "cancel-in-progress: ${{ github.event_name == 'pull_request' }}" in workflow
    assert "CI_UV_CACHE_DEPENDENCY_GLOB" in workflow
    assert "actions: read" in workflow
    assert "**/pyproject.toml" not in workflow
    assert '--shard-count "$CI_PLAN_SHARD_COUNT"' in collector
    assert "--ignore" not in collector
    assert "--deselect" not in collector
    assert payload["env"]["CI_PYTHON_VERSION"] == "3.12.14"
    assert "test-plan" not in jobs
    assert "tests" not in jobs
    assert "coverage-plan" not in jobs
    for name in (
        "compatibility",
        "cisco-full",
        "cross-platform",
        "windows-packaged-daemon",
        "macos-skill-identity",
        "macos-gates",
    ):
        needs = jobs[name]["needs"]
        assert "native-command-evaluators" in (needs if isinstance(needs, list) else [needs])
        resources = [
            step
            for step in jobs[name]["steps"]
            if step.get("with", {}).get("name") == "pytest-native-command-projections"
        ]
        assert len(resources) == 1
        assert "if" not in resources[0]
    native_steps = jobs["native-command-evaluators"]["steps"]
    verify_index = next(
        index for index, step in enumerate(native_steps) if "verify_native_command_program.py" in step.get("run", "")
    )
    verify_step = native_steps[verify_index]
    assert "--compiler rust/target/release/guard-command-source" in verify_step["run"]
    assert "--changed-from" in verify_step["run"]
    assert "if" not in verify_step
    assert verify_step.get("continue-on-error", False) is False
    upload_index = next(
        index
        for index, step in enumerate(native_steps)
        if step.get("uses", "").startswith("actions/upload-artifact@")
        and step["with"]["name"] == "pytest-native-command-evaluators"
    )
    assert verify_index < upload_index
    assert "if" not in native_steps[upload_index]

    for planner, executor, version, env_name, count, width in (
        ("pytest-shard-plan", "coverage", "3.12", "CI_PYTHON_VERSION", 128, 3),
    ):
        plan_job = jobs[planner]
        execution_job = jobs[executor]
        assert set(execution_job["needs"]) == {planner, "plan", "native-command-evaluators"}
        # Coverage consumes the planner-emitted shard indices via a dynamic matrix
        # rather than a static literal range, so assert the expression references
        # the pytest-shard-plan output and that the planner emits the expected count.
        raw_index = execution_job["strategy"]["matrix"]["shard-index"]
        assert "fromJSON" in str(raw_index) and "pytest-shard-plan.outputs.shard-indices" in str(raw_index)
        for job in (plan_job, execution_job):
            setup = next(step for step in job["steps"] if step.get("uses") == "./.github/actions/setup-ci-python")
            assert setup["with"]["python-version"] == "${{ env." + env_name + " }}"
        plan = next(step for step in plan_job["steps"] if step.get("uses") == "./.github/actions/plan-pytest")
        assert plan["with"]["python-version"] == version
        assert plan["timeout-minutes"] == 5
        assert plan_job["timeout-minutes"] > plan["timeout-minutes"]
        # shard-count is a `${{ env.NAME }}` reference into the workflow env block.
        raw_count = str(plan["with"]["shard-count"])
        env_ref = re.fullmatch(r"\$\{\{\s*env\.([A-Z0-9_]+)\s*\}\}", raw_count)
        resolved = int(workflow_env[env_ref.group(1)]) if env_ref else int(raw_count)
        assert resolved == count
        download = next(
            step for step in execution_job["steps"] if step.get("uses", "").startswith("actions/download-artifact@")
        )
        assert download["with"]["name"] == f"pytest-shard-plan-{version}"
        native_download = next(
            step
            for step in execution_job["steps"]
            if step.get("uses", "").startswith("actions/download-artifact@")
            and step["with"]["name"] == "pytest-native-command-evaluators"
        )
        assert native_download["with"]["path"] == "rust/target/release"
        commands = "\n".join(step.get("run", "") for step in execution_job["steps"])
        assert "HOL_GUARD_NATIVE_TEST_SOURCE_COMPILER=$GITHUB_WORKSPACE/" in commands
        assert "HOL_GUARD_NATIVE_BINARY=$GITHUB_WORKSPACE/" in commands
        assert "HOL_GUARD_NATIVE_REGRESSION=1" in commands
        assert f"shard-%0{width}d.txt" in commands
        assert "python scripts/ci/pytest_shard.py" not in commands
        assert "--ignore" not in commands
        assert '"@$shard_file"' in commands
        assert "--coverage-resources" in commands
        assert "--dist loadfile --max-worker-restart 0 --no-loadscope-reorder" in commands
        assert "-n 4" not in commands

    coverage_job = _workflow_job(workflow, "coverage", "duration-manifest-candidate")
    scheduling_job = "\n".join(step.get("run", "") for step in jobs["scheduling-sensitive"]["steps"])
    assert "--cov --cov-branch --cov-report=" in coverage_job
    assert 'github.event_name }}" != "pull_request"' in coverage_job
    assert "coverage_args=(--cov --cov-branch --cov-report=)" in coverage_job
    coverage_upload = next(
        step for step in jobs["coverage"]["steps"] if step.get("name") == "Upload pytest coverage data artifact"
    )
    assert coverage_upload["if"] == "always() && github.event_name != 'pull_request'"
    assert "COVERAGE_CORE" not in coverage_job
    assert "-p pytest_coverage_core" not in coverage_job
    assert jobs["coverage"]["name"] == "coverage (3.12, ${{ matrix.shard-index }})"
    assert set(jobs["compatibility"]["strategy"]["matrix"]["python-version"]) == {"3.10", "3.11", "3.13", "3.14"}
    selected = shlex.split(scheduling_job)
    for node in SCHEDULING_ONLY_NODE_IDS:
        assert node in selected or node.split("[", 1)[0] in selected or node.split("::", 1)[0] in selected
    redundant_deselections = re.findall(r"--deselect '?([^'\s]+)'?", coverage_job)
    assert set(redundant_deselections) <= SCHEDULING_ONLY_NODE_IDS | SANDBOX_GATE_FILES
    assert coverage_job.count("--deselect ") == len(set(redundant_deselections))
    assert {STORAGE_LIVENESS_NODE} <= SCHEDULING_ONLY_NODE_IDS
    assert jobs["scheduling-sensitive"]["strategy"]["matrix"]["python-version"] == ["3.12.14", "3.14.7"]
    timing_setup = next(
        step
        for step in jobs["scheduling-sensitive"]["steps"]
        if step.get("uses") == "./.github/actions/setup-ci-python"
    )
    assert timing_setup["with"]["python-version"] == "${{ matrix.python-version }}"
    assert "--cov" not in scheduling_job

    candidate = jobs["duration-manifest-candidate"]
    assert candidate["needs"] == ["coverage", "pytest-shard-plan"]
    # Main's skipped PR planner must not trigger an implicit success() check.
    # Cancellation and incomplete producers must still prevent publication.
    assert " ".join(candidate["if"].split()) == (
        "!cancelled() && needs.coverage.result == 'success' && needs.pytest-shard-plan.result == 'success'"
    )
    assert 'if [ "${#reports[@]}" -ne "${{ needs.pytest-shard-plan.outputs.shard-count }}" ];' in "\n".join(
        step.get("run", "") for step in candidate["steps"]
    )
    sonar_job = _workflow_job(workflow, "sonar", "scheduling-sensitive")
    assert "bash scripts/ci/prepare_sonar_analysis.sh" in sonar_job
    sonar_setup = (ROOT / "scripts/ci/prepare_sonar_analysis.sh").read_text(encoding="utf-8")
    assert 'test "${#reports[@]}" -eq "${CI_PYTEST_COVERAGE_SHARDS:-128}"' in sonar_setup
    assert "vars.SONAR_CI_ENABLED == 'true'" in jobs["sonar-context"]["if"]
    assert set(jobs["sonar"]["needs"]) == {
        "sonar-context",
        "sonar-rust-coverage",
        "native-workspace",
        "native-workspace-runtime",
        "coverage",
    }
    assert "needs.sonar-rust-coverage.result == 'success'" in jobs["sonar"]["if"]
    assert "needs.native-workspace.result == 'success'" in jobs["sonar"]["if"]
    assert "needs.native-workspace-runtime.result == 'success'" in jobs["sonar"]["if"]
    assert "needs.coverage.result == 'success'" in jobs["sonar"]["if"]
    gate = jobs["required"]
    assert gate["name"] == "hol-guard / required"
    assert gate["if"] == "always()"
    assert "ci-python-312" not in jobs
    assert {
        "quality",
        "native-command-evaluators",
        "pytest-shard-plan",
        "coverage",
        "compatibility",
        "scheduling-sensitive",
        "native-workspace",
        "native-workspace-runtime",
        "plan",
    } <= set(gate["needs"])

    cache_consumers = (
        ("compatibility", "pi-exact-continuation", 1),
        ("cross-platform", "windows-installed-wheel", 2),
        ("windows-installed-wheel", "windows-pi-recovery", 2),
        ("windows-packaged-daemon", "macos-native-runtime", 2),
        ("macos-skill-identity", "macos-gates", 2),
        ("macos-gates", "required", 2),
    )
    for job_name, next_job_name, expected_count in cache_consumers:
        job = _workflow_job(workflow, job_name, next_job_name)
        assert job.count("save-cache: false") >= expected_count


def test_ci_jobs_cannot_inherit_the_six_hour_default_timeout() -> None:
    """A missing timeout-minutes is GitHub's 360-minute default."""

    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    missing = sorted(name for name, job in jobs.items() if "timeout-minutes" not in job)
    assert missing == []
    # Observed successes: dashboard ~79s, cross-platform Windows ~103s, cisco-full ~213s.
    assert jobs["dashboard"]["timeout-minutes"] == 10
    assert jobs["cisco-full"]["timeout-minutes"] == 15
    assert jobs["cross-platform"]["timeout-minutes"] == 15


@pytest.mark.parametrize(
    "failed_dependency", ["NATIVE_PRODUCER_RESULT", "COVERAGE_RESULT", "SCHEDULING_SENSITIVE_RESULT"]
)
@pytest.mark.parametrize("result", ["failure", "skipped", "cancelled"])
def test_required_python_gate_rejects_incomplete_coverage_or_timing_proofs(failed_dependency: str, result: str) -> None:
    """Verify required Python gate rejects incomplete coverage or timing proofs."""
    workflow = expand_ci_job_actions(yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text()))
    step = workflow["jobs"]["required"]["steps"][1]
    env = dict(os.environ, **dict.fromkeys(step["env"], "success"))
    env[failed_dependency] = result

    completed = subprocess.run(["bash", "-e", "-c", step["run"]], env=env, capture_output=True, check=False)

    assert completed.returncode != 0


def test_sonar_scope_includes_native_rust_workspace() -> None:
    config = (ROOT / "sonar-project.properties").read_text(encoding="utf-8")
    properties = dict(
        line.split("=", 1) for line in config.splitlines() if line and not line.startswith("#") and "=" in line
    )

    assert properties["sonar.sources"] == "src,rust"
    assert properties["sonar.tests"] == "tests,rust"
    assert properties["sonar.test.inclusions"] == (
        "**/test_*.py,rust/**/tests/**/*.rs,rust/**/*_tests.rs,"
        "rust/crates/guard-command/testdata/generate_*_fixtures.py,"
        "rust/crates/guard-runtime/testdata/**/*.py"
    )
    assert properties["sonar.rust.cargo.manifestPaths"] == "rust/Cargo.toml"
    assert "src/codex_plugin_scanner/guard/daemon/static/**" in properties["sonar.exclusions"]
    assert "rust/**/tests/**" in properties["sonar.exclusions"]
    assert "rust/**/*_tests.rs" in properties["sonar.exclusions"]
    assert "src/codex_plugin_scanner/guard/daemon/static/**" in properties["sonar.cpd.exclusions"]
    assert "tests/**" in properties["sonar.cpd.exclusions"]
    assert "rust/**/tests/**" in properties["sonar.cpd.exclusions"]
    assert "rust/**/*_tests.rs" in properties["sonar.cpd.exclusions"]


def test_native_contract_preflight_is_required_without_delaying_artifact_fanout() -> None:
    document = expand_ci_job_actions(yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text()))
    producer = document["jobs"]["native-command-evaluators"]
    steps = producer["steps"]
    rust = next(step for step in steps if step.get("uses") == "./.github/actions/setup-rust")
    assert "components" not in rust["with"]
    formatting = next(
        step
        for step in document["jobs"]["native-workspace"]["steps"]
        if step.get("name") == "Check native formatting in the required Clippy job"
    )
    assert 'cargo +"$toolchain" fmt --manifest-path rust/Cargo.toml --all --check' in formatting["run"]
    assert formatting["if"] == "matrix.check == 'clippy'"
    assert not formatting.get("continue-on-error", False)
    assert "native-workspace" in document["jobs"]["required"]["needs"]
    compilation = next(i for i, step in enumerate(steps) if "cargo build" in step.get("run", ""))
    verification = next(i for i, step in enumerate(steps) if "verify_native_command_program.py" in step.get("run", ""))
    uploads = [i for i, step in enumerate(steps) if step.get("uses", "").startswith("actions/upload-artifact@")]
    assert compilation < verification < min(uploads)
    assert "if" not in steps[verification]
    assert not steps[verification].get("continue-on-error", False)

    # Native contracts still block the required result, but do not withhold
    # already-verified compiler/runtime artifacts from the coverage fan-out.
    gates = document["jobs"]["native-gates"]
    assert set(gates["needs"]) == {"plan", "native-command-evaluators"}
    checks = [
        step for step in gates["steps"] if step.get("name") == "Check native contract groups after artifact fan-out"
    ]
    assert len(checks) == 1
    check = checks[0]
    assert check["if"] == "matrix.shard-index == 0"
    assert not check.get("continue-on-error", False)
    assert "test_native_contract_validates_every_authored_signature_without_rewriting_evidence" in check["run"]
    assert "test_install_writes_managed_extension_that_denies_on_hook_errors" in check["run"]
    assert "test_managed_extension_fails_safe_on_ambiguous_success_payloads" in check["run"]
    assert "test_pi_legacy_source_contract" not in check["run"]
    assert "--ignore" not in check["run"] and "--deselect" not in check["run"]
    assert check["env"]["HOL_GUARD_NATIVE_REGRESSION"] == "1"
    assert "native-gates" in document["jobs"]["required"]["needs"]
    assert '"native-gates"' in document["jobs"]["required"]["steps"][0]["run"]

    assert "coverage-plan" not in document["jobs"]
    # Only coverage waits for the plan. Gates and wheels start from the producer.
    assert not any(step.get("uses") == "./.github/actions/plan-pytest" for step in steps)
    planner = document["jobs"]["pytest-shard-plan"]
    # It starts beside the evaluators; test_ci_wait_for_run_job.py pins its wait.
    assert planner["needs"] == "plan"
    waiting = {name for name, job in document["jobs"].items() if "pytest-shard-plan" in job.get("needs", [])}
    assert waiting == {"coverage", "duration-manifest-candidate", "required"}
    steps = planner["steps"]
    matching = next(i for i, step in enumerate(steps) if "projection_receipt.py" in step.get("run", ""))
    assert "--restore ||" in steps[matching]["run"] and "--prepare-directory" in steps[matching]["run"]
    cached = next(i for i, step in enumerate(steps) if step.get("id") == "pytest-plan-cache")
    planning = next(i for i, step in enumerate(steps) if step.get("uses") == "./.github/actions/plan-pytest")
    binding = next(
        i for i, step in enumerate(steps) if step.get("name") == "Bind the compiled native runtime for test discovery"
    )
    assert matching < cached < binding < planning
    # A failed-jobs rerun days later still needs the plan, new or restored.
    plan_action = yaml.safe_load((ROOT / ".github/actions/plan-pytest/action.yml").read_text(encoding="utf-8"))
    uploads = [
        step
        for step in [*steps, *plan_action["runs"]["steps"]]
        if step.get("uses", "").startswith("actions/upload-artifact@")
        and step["with"]["name"].startswith("pytest-shard-plan-")
    ]
    assert [step["with"]["retention-days"] for step in uploads] == [7, 7]
    assert "HOL_GUARD_NATIVE_BINARY=$GITHUB_WORKSPACE/rust/target/release/hol-guard-runtime" in steps[binding]["run"]
    assert sum(step.get("uses") == "./.github/actions/setup-ci-python" for step in steps) == 1
    assert (
        document["jobs"]["coverage"]["strategy"]["matrix"]["shard-index"]
        == "${{ fromJSON(needs.pytest-shard-plan.outputs.shard-indices) }}"
    )
