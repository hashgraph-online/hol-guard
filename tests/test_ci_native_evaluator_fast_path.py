"""Guard the fast artifact producer without weakening native replay coverage."""

from __future__ import annotations

from pathlib import Path

import yaml

from tests.native_gate_shard import HALF_SHARE, SHARD_LISTING
from tests.support.ci_workflow import expand_ci_job_actions

ROOT = Path(__file__).resolve().parents[1]


def _jobs() -> dict:
    document = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    return expand_ci_job_actions(document)["jobs"]


def test_native_evaluator_produces_verified_artifacts_before_python_gates() -> None:
    jobs = _jobs()
    producer = jobs["native-command-evaluators"]["steps"]
    names = [step.get("name") for step in producer]
    assert "Build native command evaluators once for pytest shards" in names
    assert "Verify generated native command catalogs before pytest fan-out" in names
    assert names.index("Verify generated native command catalogs before pytest fan-out") < names.index(
        "Upload native command evaluators"
    )
    assert "Upload matching native command projections" in names
    identity = next(step for step in producer if step.get("id") == "identity")
    build = next(
        step for step in producer if step.get("name") == "Build native command evaluators once for pytest shards"
    )
    assert "sync_repo_version.py --check" in identity["run"]
    assert build["env"]["HOL_GUARD_PACKAGE_VERSION"] == "${{ steps.identity.outputs.version }}"
    assert build["env"]["HOL_GUARD_BUILD_SHA"] == "${{ steps.identity.outputs.source_sha }}"

    # Public catalogs must be regenerated from the staged trust bindings before
    # they are uploaded. All consumers must receive the same verified artifacts.
    assert sum(step.get("uses") == "./.github/actions/setup-ci-python" for step in producer) == 1
    verified = names.index("Verify generated native command catalogs before pytest fan-out")
    python = next(i for i, step in enumerate(producer) if step.get("uses") == "./.github/actions/setup-ci-python")
    assert python < verified < names.index("Upload matching native command projections")
    assert producer[verified]["env"]["PREPARE_DIRECTORY"] == "true"
    # The catalog check also writes and checks the directory, from one inventory.
    prepared, plain = (
        producer[verified]["run"].split('if [[ "$PREPARE_DIRECTORY" == "true" ]]; then', 1)[1].split("else")
    )
    assert "HOL_GUARD_NATIVE=force" in prepared
    assert 'verify_native_command_program.py "${arguments[@]}" --prepare-directory' in prepared
    assert "--prepare-directory" not in plain

    # Native contract checks and replay cases do not delay the artifact producer.
    assert not any("uv run --no-sync pytest" in step.get("run", "") for step in producer)
    assert not any("Benign false-positive and Gauntlet replay gates" in str(name) for name in names)


def test_native_replay_shards_are_complete_and_required() -> None:
    jobs = _jobs()
    job = jobs["native-gates"]
    assert set(job["needs"]) == {"plan", "native-command-evaluators"}
    assert job["strategy"]["fail-fast"] is False
    shards = job["strategy"]["matrix"]["shard-index"]
    assert shards == list(range(72))
    assert job["timeout-minutes"] == 25
    steps = job["steps"]
    assert any(step.get("uses") == "./.github/actions/setup-ci-python" for step in steps)

    downloads = [
        step.get("with", {}).get("name")
        for step in steps
        if step.get("uses", "").startswith("actions/download-artifact@")
    ]
    assert "pytest-native-command-evaluators" in downloads
    assert any(step.get("uses") == "./.github/actions/restore-command-projections" for step in steps)

    contracts = next(
        step for step in steps if step.get("name") == "Check native contract groups after artifact fan-out"
    )
    assert contracts["if"] == "matrix.shard-index == 0"
    assert "test_native_contract_validates_every_authored_signature" in contracts["run"]
    assert "test_install_writes_managed_extension_that_denies_on_hook_errors" in contracts["run"]
    assert "test_managed_extension_fails_safe_on_ambiguous_success_payloads" in contracts["run"]
    # Exactly one shard runs the real box, and not the one with the groups above.
    box = next(step for step in steps if step.get("name") == "Start the real Linux box as an unprivileged user")
    assert box["if"] == f"matrix.shard-index == {HALF_SHARE}"
    assert box["env"]["HOL_GUARD_REQUIRE_LINUX_BOX"] == "1"
    assert "tests/test_guard_restricted_linux_box.py" in box["run"]

    replay = next(
        step
        for step in steps
        if step.get("name") == "Benign false-positive and Gauntlet replay gates (model-free, native path)"
    )
    # A SHARD_COUNT that disagrees with the matrix silently drops gate cases
    # or runs them twice, and the gate reports green either way.
    assert replay["env"]["SHARD_COUNT"] == len(shards)
    # tests/test_ci_native_gate_shard.py proves that the plugin's shards are
    # disjoint and complete. Without the plugin no listing would exist.
    assert "--select-in-pytest" in replay["run"]
    assert "-p tests.native_gate_shard " in replay["run"]
    assert '"${gates[@]}"' in replay["run"]
    assert f"test -s {SHARD_LISTING}" in replay["run"]
    assert "-n 4 --dist worksteal --max-worker-restart 0" in replay["run"]
    assert "-p tests.native_gate_failure_reporter" in replay["run"]
    assert "-p tests.native_gate_outcomes " in replay["run"]
    assert "wc -l" not in replay["run"]
    for gate_file in (
        "tests/test_guard_benign_false_positive_gate.py",
        "tests/test_guard_benign_gate_entry_on.py",
        "tests/test_guard_gauntlet_replay_gate.py",
        "tests/test_guard_command_corpus_benign_allow.py",
    ):
        assert gate_file in replay["run"]

    required = jobs["required"]
    assert "native-gates" in required["needs"]
    assert '"native-gates"' in required["steps"][0]["run"]


def test_dashboard_wheel_consumes_verified_linux_evaluator_artifacts() -> None:
    jobs = _jobs()
    job = jobs["dashboard-integration-wheel"]
    # The job starts beside the evaluators and waits for their success.
    wait = next(i for i, step in enumerate(job["steps"]) if "wait_for_run_job" in step.get("run", ""))
    assert "wait_for_run_job native-command-evaluators " in job["steps"][wait]["run"]
    downloads = [
        step.get("with", {}).get("name")
        for step in job["steps"][wait:]
        if step.get("uses", "").startswith("actions/download-artifact@")
    ]
    assert "pytest-native-command-evaluators" in downloads
    assert not any("cargo build" in step.get("run", "") for step in job["steps"])


def test_dashboard_wheel_names_the_cached_runtime_build_sha() -> None:
    job = _jobs()["dashboard-integration-wheel"]
    identity = next(step["run"] for step in job["steps"] if step.get("name") == "Resolve wheel identity")
    assert "capabilities --json | jq -r '.build_sha'" in identity
    assert "git rev-parse HEAD" not in identity
    seal = next(step["run"] for step in job["steps"] if step.get("name") == "Build the universal wheel")
    assert 'HOL_GUARD_BUNDLE_SOURCE_SHA="$SOURCE_SHA" uv build --wheel' in seal
