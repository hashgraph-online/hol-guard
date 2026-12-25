from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

import pytest

from scripts.ci.build_pytest_shard_plan import (
    NATIVE_OFFLINE_UPGRADE_FILES,
    SANDBOX_GATE_FILES,
    SCHEDULING_ONLY_NODE_IDS,
    _split_file_nodes,
    build_affinity_node_shards,
    estimate_node_durations,
    node_file,
    order_for_workers,
    write_shard_plan,
)
from scripts.ci.pytest_duration_manifest import node_id_digest
from tests.support.ci_workflow import expand_ci_job_actions


def _durations(nodes: list[str], *, seconds: float = 1.0) -> dict[str, float]:
    return {node_id_digest(node_id): seconds for node_id in nodes}


def test_dedicated_offline_upgrade_is_excluded_from_ordinary_shards() -> None:
    nodes = [f"{path}::test_upgrade" for path in NATIVE_OFFLINE_UPGRADE_FILES]
    ordinary = "tests/test_ordinary.py::test_control"
    shards, loads = build_affinity_node_shards([*nodes, ordinary], 1, _durations(nodes, seconds=600))
    assert shards == [[ordinary]]
    assert loads == [1.0]


@pytest.mark.parametrize("known_durations", [False, True])
def test_offline_cache_keeps_all_eighteen_cases_in_two_fixture_groups(known_durations: bool) -> None:
    module = "tests/test_native_offline_cache.py"
    cases = [
        "test_export_adapter_leaves_exclusive_destination_creation_to_native",
        "test_complete_export_import_and_cached_vs_uncached_enable",
        "test_import_rejects_corruption_missing_wrong_release_and_traversal[corrupt-object]",
        "test_import_rejects_corruption_missing_wrong_release_and_traversal[missing-object]",
        "test_import_rejects_corruption_missing_wrong_release_and_traversal[wrong-root]",
        "test_import_rejects_corruption_missing_wrong_release_and_traversal[symlink]",
        "test_native_archive_admissibility_rejects_malicious_zip[traversal]",
        "test_native_archive_admissibility_rejects_malicious_zip[duplicate]",
        "test_native_archive_admissibility_rejects_malicious_zip[symlink]",
        "test_native_archive_admissibility_rejects_malicious_zip[compressed]",
        "test_native_archive_admissibility_rejects_malicious_zip[digest]",
        "test_active_pending_and_inflight_pins_and_inactive_eviction",
        "test_prefetch_rejects_unsigned_authority",
        "test_native_remote_prefetch_rejects_expiry_freeze_and_engine_substitution[expired]",
        "test_native_remote_prefetch_rejects_expiry_freeze_and_engine_substitution[future]",
        "test_native_remote_prefetch_rejects_expiry_freeze_and_engine_substitution[engine]",
        "test_production_cli_prefetch_and_import",
        "test_production_cleanup_captures_sql_pins_and_rejects_sql_loss",
    ]
    offline_nodes = [f"{module}::{case}" for case in cases]
    filler = [f"tests/test_filler_{index}.py::test_control" for index in range(128)]
    durations = _durations(offline_nodes, seconds=60.0) if known_durations else {}

    shards, _loads = build_affinity_node_shards(offline_nodes + filler, 128, durations)

    assert len(offline_nodes) == 18
    assert len(shards) == 128
    assert sorted(node for shard in shards for node in shard) == sorted(offline_nodes + filler)
    actual_groups = {
        frozenset(node for node in shard if node_file(node) == module)
        for shard in shards
        if any(node_file(node) == module for node in shard)
    }
    export_validation = frozenset(offline_nodes[1:6])
    remaining = frozenset(offline_nodes) - export_validation
    assert sorted(map(len, actual_groups)) == [5, 13]
    assert actual_groups == {export_validation, remaining}


@pytest.mark.parametrize("known_durations", [False, True])
def test_decision_corpus_retains_single_process_affinity(known_durations: bool) -> None:
    module = "tests/test_guard_command_decision_diff.py"
    corpus_nodes = [f"{module}::test_report[{index}]" for index in range(16)]
    filler = [f"tests/test_filler_{index}.py::test_control" for index in range(128)]
    durations = _durations(corpus_nodes, seconds=60.0) if known_durations else {}

    shards, _loads = build_affinity_node_shards(corpus_nodes + filler, 128, durations)

    assert len(shards) == 128
    assert sorted(node for shard in shards for node in shard) == sorted(corpus_nodes + filler)
    owners = [shard for shard in shards if any(node_file(node) == module for node in shard)]
    assert len(owners) == 1
    assert sorted(node for node in owners[0] if node_file(node) == module) == sorted(corpus_nodes)


def test_isolated_function_excludes_all_parameters_without_matching_other_tests(monkeypatch) -> None:
    from scripts.ci import build_pytest_shard_plan as planner

    parent = "tests/test_probe.py::test_latency"
    isolated = [f"{parent}[first]", f"{parent}[second]"]
    retained = [f"{parent}_control[value]", "tests/test_other.py::test_latency[first]"]
    monkeypatch.setattr(planner, "SCHEDULING_ONLY_NODE_IDS", frozenset({parent}))

    shards, _loads = build_affinity_node_shards(isolated + retained, 1, {})

    assert shards == [sorted(retained)]


def test_new_parameters_inherit_unsplit_duration_without_overriding_observations() -> None:
    parent = "tests/test_corpus.py::test_all_cases"
    nodes = [f"{parent}[{index}]" for index in range(4)]
    durations = {node_id_digest(parent): 320.0, node_id_digest(nodes[0]): 90.0}

    assert estimate_node_durations(nodes, durations) == {
        nodes[0]: 90.0,
        nodes[1]: 80.0,
        nodes[2]: 80.0,
        nodes[3]: 80.0,
    }


def test_parameterized_long_corpus_is_distributed_on_first_run() -> None:
    parent = "tests/test_corpus.py::test_all_cases"
    corpus = [f"{parent}[{index}]" for index in range(32)]
    filler = [f"tests/test_filler_{index}.py::test_one" for index in range(32)]
    durations = {node_id_digest(parent): 320.0}

    shards, loads = build_affinity_node_shards(corpus + filler, 8, durations)

    assert max(loads) <= 50.0
    assert sum(any(node in corpus for node in shard) for shard in shards) == 8
    assert sorted(node for shard in shards for node in shard) == sorted(corpus + filler)


def test_affinity_plan_covers_every_node_once_and_is_deterministic() -> None:
    nodes = [f"tests/test_{file_index}.py::test_{test_index}" for file_index in range(8) for test_index in range(8)]
    durations = _durations(nodes)

    first, first_loads = build_affinity_node_shards(nodes, 4, durations)
    second, second_loads = build_affinity_node_shards(nodes, 4, durations)

    assert first == second
    assert first_loads == second_loads
    flattened = [node_id for shard in first for node_id in shard]
    assert sorted(flattened) == sorted(nodes)
    assert len(flattened) == len(set(flattened))
    owning_shards = {
        file_path: {
            shard_index
            for shard_index, shard in enumerate(first)
            if any(node_file(node_id) == file_path for node_id in shard)
        }
        for file_path in {node_file(node_id) for node_id in nodes}
    }
    assert all(len(shard_indexes) == 1 for shard_indexes in owning_shards.values())


def test_scheduling_only_nodes_cannot_own_or_inflate_a_coverage_shard() -> None:
    scheduling_nodes = sorted(SCHEDULING_ONLY_NODE_IDS)
    # A similarly named test in the same file still belongs in coverage.
    traced_nodes = [f"{node}_followup" for node in scheduling_nodes]
    durations = {**_durations(scheduling_nodes, seconds=600.0), **_durations(traced_nodes)}

    shards, loads = build_affinity_node_shards(scheduling_nodes + traced_nodes, len(traced_nodes), durations)

    assert all(shards)
    assert sorted(node for shard in shards for node in shard) == sorted(traced_nodes)
    assert loads == [1.0] * len(traced_nodes)
    assert not SCHEDULING_ONLY_NODE_IDS.intersection(node for shard in shards for node in shard)


def test_sandbox_gate_files_never_reach_a_coverage_shard() -> None:
    gate_nodes = [f"{path}::test_case[{index}]" for index, path in enumerate(sorted(SANDBOX_GATE_FILES))]
    kept = ["tests/test_guard_benign_false_positive_gate_support.py::test_case"]

    shards, _ = build_affinity_node_shards(gate_nodes + kept, 1, _durations(gate_nodes + kept))

    assert sorted(node for shard in shards for node in shard) == kept


def test_hung_continuation_timing_runs_in_required_dedicated_lane_not_parallel_shards() -> None:
    import yaml

    module = "tests/test_guard_continuation_contract.py"
    timing_node = f"{module}::test_bounded_adapter_cancels_a_hung_worker_and_records_timeout"
    ordinary_node = f"{module}::test_failed_attempt_persistence_never_populates_the_in_memory_cache"
    shards, _loads = build_affinity_node_shards([timing_node, ordinary_node], 1, {})
    assert shards == [[ordinary_node]]

    root = Path(__file__).resolve().parents[1]
    jobs = expand_ci_job_actions(yaml.safe_load((root / ".github/workflows/ci.yml").read_text()))["jobs"]
    timing_step = next(
        step
        for step in jobs["scheduling-sensitive"]["steps"]
        if step.get("name") == "Run scheduling-sensitive tests untraced"
    )
    assert "if" not in timing_step
    selected = shlex.split(timing_step["run"])
    assert module in selected or timing_node in selected
    assert "scheduling-sensitive" in jobs["required"]["needs"]


def test_full_corpus_process_timing_runs_serially_without_losing_other_report_checks() -> None:
    import yaml

    module = "tests/test_guard_command_decision_diff.py"
    timing_node = f"{module}::test_fresh_process_report_is_environment_independent_and_bounded"
    ordinary_node = f"{module}::test_report_contains_only_privacy_safe_deterministic_evidence"
    shards, _ = build_affinity_node_shards([f"{timing_node}[pacific]", ordinary_node], 1, {})
    assert shards == [[ordinary_node]]
    root = Path(__file__).resolve().parents[1]
    jobs = expand_ci_job_actions(yaml.safe_load((root / ".github/workflows/ci.yml").read_text()))["jobs"]
    timing_step = next(
        step
        for step in jobs["scheduling-sensitive"]["steps"]
        if step.get("name") == "Run scheduling-sensitive tests untraced"
    )
    assert "if" not in timing_step
    match = re.search(r"nodes=\((.*?)\n\s*\)", timing_step["run"], re.S)
    assert match is not None
    nodes = shlex.split(match.group(1))
    assert nodes.count(timing_node) == 1
    # Use the existing short slice without shifting the other timing workloads.
    assert nodes.index(timing_node) % 4 == 1
    # Both corpus runs take minutes, so one slice must never hold the two of them.
    corpus_node = (
        "tests/test_guard_command_corpus.py::"
        "test_full_native_evaluation_matches_contract_and_reports_original_oracle_differences"
    )
    slices = len(jobs["scheduling-sensitive"]["strategy"]["matrix"]["slice"])
    assert nodes.count(corpus_node) == 1
    assert nodes.index(corpus_node) % slices != nodes.index(timing_node) % slices
    assert "-n" not in shlex.split(timing_step["run"])
    assert "scheduling-sensitive" in jobs["required"]["needs"]


@pytest.mark.parametrize("condition", ["false", "github.event_name == 'schedule'"])
def test_hung_continuation_routing_rejects_conditional_execution(monkeypatch, condition: str) -> None:
    original = expand_ci_job_actions

    def with_conditional_timing_step(workflow):
        expanded = original(workflow)
        for step in expanded["jobs"]["scheduling-sensitive"]["steps"]:
            if step.get("name") == "Run scheduling-sensitive tests untraced":
                step["if"] = condition
        return expanded

    monkeypatch.setattr(f"{__name__}.expand_ci_job_actions", with_conditional_timing_step)
    with pytest.raises(AssertionError):
        test_hung_continuation_timing_runs_in_required_dedicated_lane_not_parallel_shards()


def test_affinity_plan_splits_only_an_oversized_file() -> None:
    large = [f"tests/test_large.py::test_{index}" for index in range(24)]
    small = [f"tests/test_small_{index}.py::test_one" for index in range(6)]
    nodes = large + small
    durations = _durations(nodes)

    shards, loads = build_affinity_node_shards(nodes, 6, durations)

    large_owners = {
        shard_index
        for shard_index, shard in enumerate(shards)
        if any(node_file(node_id) == "tests/test_large.py" for node_id in shard)
    }
    assert 1 < len(large_owners) < 6
    assert max(loads) - min(loads) <= 1.0


def test_file_packing_adds_bins_when_total_duration_lower_bound_is_insufficient() -> None:
    file_path = "tests/test_reports.py"
    estimates = {
        f"{file_path}::test_report[utc]": 47.0,
        f"{file_path}::test_report[pacific]": 47.0,
        f"{file_path}::test_source_binding": 41.0,
    }

    groups = _split_file_nodes(file_path, list(estimates), estimates, target_seconds=75.0)

    assert len(groups) == 3
    assert sorted(node for _path, _index, nodes, _load in groups for node in nodes) == sorted(estimates)
    assert all(load <= 75.0 for _path, _index, _nodes, load in groups)


def test_file_packing_allows_only_individually_oversized_nodes_to_exceed_target() -> None:
    file_path = "tests/test_soak.py"
    estimates = {f"{file_path}::test_soak": 100.0}
    estimates.update({f"{file_path}::test_small_{index}": 10.0 for index in range(4)})

    groups = _split_file_nodes(file_path, list(estimates), estimates, target_seconds=50.0)

    assert sorted(node for _path, _index, nodes, _load in groups for node in nodes) == sorted(estimates)
    assert all(load <= 50.0 or len(nodes) == 1 for _path, _index, nodes, load in groups)


def test_file_packing_preserves_existing_small_whole_file_allowance() -> None:
    file_path = "tests/test_small.py"
    estimates = {f"{file_path}::test_{index}": 40.0 for index in range(2)}

    groups = _split_file_nodes(file_path, list(estimates), estimates, target_seconds=75.0)

    assert len(groups) == 1
    assert groups[0][2] == sorted(estimates)
    assert groups[0][3] == 80.0


def test_affinity_plan_caps_large_files_without_duration_telemetry() -> None:
    large = [f"tests/test_slow.py::test_{index}" for index in range(148)]
    filler = [f"tests/test_filler_{index}.py::test_one" for index in range(148)]

    shards, _loads = build_affinity_node_shards(large + filler, 8, {})

    large_nodes_per_shard = [sum(node_file(node_id) == "tests/test_slow.py" for node_id in shard) for shard in shards]
    assert max(large_nodes_per_shard) <= 32
    assert sum(count > 0 for count in large_nodes_per_shard) == 8


def test_affinity_plan_rejects_duplicate_or_invalid_nodes() -> None:
    with pytest.raises(ValueError, match="unique"):
        build_affinity_node_shards(
            ["tests/test_a.py::test_a", "tests/test_a.py::test_a"],
            1,
            {},
        )
    with pytest.raises(ValueError, match="invalid pytest node"):
        build_affinity_node_shards(["outside/test_a.py::test_a"], 1, {})
    with pytest.raises(ValueError, match="invalid pytest node"):
        build_affinity_node_shards(["tests/test_a.py::test_a\ninjected"], 1, {})


def test_slowest_files_of_a_shard_start_first() -> None:
    seconds = {f"tests/test_{index:02}.py::test_case": float(index) for index in range(1, 13)}
    nodes = [*seconds, "tests/test_12.py::test_another"]
    estimates = {**seconds, "tests/test_12.py::test_another": 0.5}

    ordered = order_for_workers(nodes, estimates)

    assert sorted(ordered) == sorted(nodes)
    assert ordered[:2] == ["tests/test_12.py::test_another", "tests/test_12.py::test_case"]
    # The four slowest, then the four shortest beside them, then the others from the slowest down.
    assert [int(node[11:13]) for node in ordered[1:]] == [12, 11, 10, 9, 4, 3, 2, 1, 8, 7, 6, 5]


def test_write_shard_plan_emits_response_files_and_metadata(tmp_path: Path) -> None:
    shards = [
        ["tests/test_a.py::test_a"],
        ["tests/test_b.py::test_b", "tests/test_b.py::test_c"],
    ]

    write_shard_plan(
        tmp_path,
        shards=shards,
        estimated_loads=[1.25, 2.5],
        manifest_used=True,
    )

    assert (tmp_path / "shard-000.txt").read_text(encoding="utf-8") == "tests/test_a.py::test_a\n"
    assert (tmp_path / "shard-001.txt").read_text(encoding="utf-8") == (
        "tests/test_b.py::test_b\ntests/test_b.py::test_c\n"
    )
    response_nodes = [
        node_id
        for response_file in sorted(tmp_path.glob("shard-*.txt"))
        for node_id in response_file.read_text(encoding="utf-8").splitlines()
    ]
    assert response_nodes == [node_id for shard in shards for node_id in shard]
    assert len(response_nodes) == len(set(response_nodes))
    assert json.loads((tmp_path / "plan.json").read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "shard_count": 2,
        "node_count": 3,
        "duration_manifest_used": True,
        "estimated_load_seconds": [1.25, 2.5],
        "node_counts": [1, 2],
        "file_counts": [1, 1],
    }


@pytest.mark.parametrize("count", [2, 64, 100, 101, 128, 192, 1001])
def test_write_shard_plan_uses_stable_minimum_width_at_every_matrix_size(tmp_path: Path, count: int) -> None:
    shards = [[f"tests/test_matrix.py::test_case_{index}"] for index in range(count)]

    write_shard_plan(tmp_path, shards=shards, estimated_loads=[1.0] * count, manifest_used=True)

    assert len(list(tmp_path.glob("shard-*.txt"))) == count
    assert [
        (tmp_path / f"shard-{index:03d}.txt").read_text(encoding="utf-8").splitlines() for index in range(count)
    ] == shards


def _printf_format(command: str) -> str:
    # Tokenize the shell instead of assuming one quoting style for its format.
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    tokens = iter(lexer)
    for token in tokens:
        if token == "printf":
            return next(tokens)
    raise AssertionError("coverage command must select a shard with printf")


@pytest.mark.parametrize(
    "command,expected",
    [
        ("shard_file=$(printf 'shard-%03d.txt' 7)", "shard-%03d.txt"),
        ('shard_file=$(printf "shard-%03d.txt" 7)', "shard-%03d.txt"),
        ('printf "path with spaces/shard-%03d.txt" 7', "path with spaces/shard-%03d.txt"),
        (r"printf 'shard-'\''%03d.txt' 7", "shard-'%03d.txt"),
        ("shard_file=$(printf shard-%03d.txt 7)", "shard-%03d.txt"),
    ],
)
def test_printf_format_respects_shell_quoting(command: str, expected: str) -> None:
    assert _printf_format(command) == expected


def test_printf_format_requires_a_printf_command() -> None:
    with pytest.raises(AssertionError, match="must select a shard"):
        _printf_format("echo no-shard-selector")


def test_live_coverage_matrix_opens_every_generated_response_file(tmp_path: Path) -> None:
    """Verify live coverage matrix opens every generated response file."""
    import yaml

    root = Path(__file__).resolve().parents[1]
    jobs = expand_ci_job_actions(yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8")))[
        "jobs"
    ]
    planner = next(
        step for step in jobs["pytest-shard-plan"]["steps"] if step.get("uses") == "./.github/actions/plan-pytest"
    )
    # shard-count is a `${{ env.NAME }}` expression referencing the workflow-level
    # env block; resolve it to the literal before int() so the placeholder is not
    # fed to int() verbatim.
    workflow_env = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8")).get("env", {})
    raw_shard = str(planner["with"]["shard-count"])
    env_match = re.fullmatch(r"\$\{\{\s*env\.([A-Z0-9_]+)\s*\}\}", raw_shard)
    count = int(workflow_env[env_match.group(1)]) if env_match else int(raw_shard)
    raw_indices = jobs["coverage"]["strategy"]["matrix"]["shard-index"]
    assert raw_indices == "${{ fromJSON(needs.pytest-shard-plan.outputs.shard-indices) }}"
    assert jobs["pytest-shard-plan"]["outputs"]["shard-count"] == "${{ steps.shard-indices.outputs.count }}"
    assert planner["with"]["shard-count"] == "${{ env.CI_PYTEST_COVERAGE_SHARDS }}"
    indices = list(range(count))
    command = next(
        step["run"] for step in jobs["coverage"]["steps"] if step.get("name", "").startswith("Run coverage shard")
    )
    format_string = _printf_format(command)
    shards = [[f"tests/test_matrix.py::test_case_{index}"] for index in indices]
    write_shard_plan(tmp_path / "pytest-shards", shards=shards, estimated_loads=[1.0] * count, manifest_used=True)
    assert [
        (tmp_path / (format_string % index)).read_text(encoding="utf-8").splitlines() for index in indices
    ] == shards


def test_unmeasured_native_file_cannot_remain_one_large_serial_group() -> None:
    nodes = [f"tests/test_unmeasured_native.py::test_case_{index:02d}" for index in range(28)]
    shards, _loads = build_affinity_node_shards(nodes, 4, {})
    assert sorted(node for shard in shards for node in shard) == nodes
    assert all(0 < len(shard) <= 8 for shard in shards)
