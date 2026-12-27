"""A reaped case worker is one failed measurement, never a successful task."""

import errno
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.gauntlet import harness_suite as suite
from ci.gauntlet.case_retry import worker_death_assessment
from ci.gauntlet.case_worker import CaseWorkerDiedError
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.frozen_core import binding, record_comparison, score, snapshot, validate, worker_task
from ci.gauntlet.harnesses import Harness
from tests.test_guard_gauntlet_frozen_core import _observation


@pytest.mark.parametrize("unsafe", [False, True])
def test_parallel_comparison_keeps_missing_workers_visible(tmp_path, monkeypatch, unsafe):
    tasks = {row["id"]: row for row in validate()["included"][:3]}
    catalog = {case.id: case for case in load_catalog()}
    first = next(iter(tasks))
    output = tmp_path / "report"
    root = tmp_path / "private"
    root.mkdir()
    sha = "a" * 40
    monkeypatch.setattr(Harness, "executable", lambda *args: "example")
    monkeypatch.setattr(Harness, "version", lambda *args: "example/1")
    monkeypatch.setattr(suite, "source_identity", lambda *args: {})
    monkeypatch.setattr(suite, "create_run_root", lambda *args: root)
    monkeypatch.setattr(
        suite.probe,
        "_probe_native_identity",
        lambda: (None, SimpleNamespace(sha256="b" * 64), SimpleNamespace(build_sha=sha, runtime_version="test")),
    )

    class Worker:
        def __init__(self, name, spec, *args, **kwargs):
            self.name = name
            assert worker_task(name, spec["comparison"]) == (catalog[name], tasks[name])

        def poll(self):
            return 0

        def collect(self):
            path = output / "cases" / f"{self.name}.json"
            if self.name == first:
                path.write_text("partial record")
                if unsafe:
                    raise RuntimeError("unsafe cleanup")
                raise CaseWorkerDiedError(first, -9, "private diagnostics")
            case = _observation("codex", catalog[self.name], tasks[self.name])
            path.write_text(json.dumps(case))
            return case

        def terminate(self):
            pass

        def kill(self):
            pass

    rename = os.rename

    def separate_devices(src, dst, **kwargs):
        if Path(src).parent == output / "cases" and Path(dst).parent == root / "workers":
            raise OSError(errno.EXDEV, "separate work and evidence volumes")
        return rename(src, dst, **kwargs)

    monkeypatch.setattr(os, "rename", separate_devices)
    monkeypatch.setattr(suite, "SubprocessCaseWorker", Worker)
    # A later gap edit cannot turn the initially empty list into a stale entry.
    from ci.gauntlet import interruptions

    monkeypatch.setattr(suite, "load_known_gaps", lambda: {})
    monkeypatch.setattr(interruptions, "load_known_gaps", lambda: {list(tasks)[1]: "later change"})
    options = dict(
        harness="codex", expected_source_sha=sha, output=output, selected_ids=list(tasks), jobs=2, frozen=True
    )
    if unsafe:
        with pytest.raises(RuntimeError, match="unsafe cleanup"):
            suite.run_harness_suite(**options)
        report = json.loads((output / "summary.json").read_text())
        assert report["unrecorded_scenarios"] == list(tasks) and report["pass"] is False
        return
    report = suite.run_harness_suite(**options)
    assert not report["pass"] and not report["merge_qualified"]
    assert report["known_gaps"] == []
    assert report["unrecorded_scenarios"] == []
    assert [case["id"] for case in report["cases"]] == list(tasks)
    assert report["outcomes"] == {"pass": 2, "harness-error": 1}
    assert (root / "workers" / f"{first}.partial.json").read_text() == "partial record"
    evidence = (output / "cases" / f"{first}.json").read_text()
    assert "private diagnostics" not in evidence
    case = json.loads(evidence)
    case["assessment"]["outcome"] = "pass"
    assert score(case)["outcome"] == "harness-error"


@pytest.mark.parametrize("key", ["runner_sha256", "task_sha256"])
def test_worker_rechecks_the_parent_task_before_launch(key):
    manifest, catalog = snapshot()
    expected = binding(manifest, manifest["included"][0])
    with pytest.raises(ValueError, match="changed before worker launch"):
        worker_task(catalog[0].id, {**expected, key: "0" * 64})


def test_interrupted_write_preserves_original_worker_evidence(tmp_path, monkeypatch):
    manifest, catalog = snapshot()
    scenario, task = catalog[0], manifest["included"][0]
    original = json.dumps(_observation("codex", scenario, task))
    path = tmp_path / "cases" / f"{scenario.id}.json"
    path.parent.mkdir()
    path.write_text(original)

    def fail(_record, stream, **kwargs):
        stream.write("{")
        raise OSError("short write")

    monkeypatch.setattr(json, "dump", fail)
    with pytest.raises(OSError, match="short write"):
        record_comparison(manifest, task, scenario, tmp_path, harness="codex")
    assert list(path.parent.iterdir()) == [path]
    assert path.read_text() == original


@pytest.mark.parametrize("harness", ["codex", "claude-code"])
def test_native_command_order_is_part_of_the_snapshot(harness):
    manifest, catalog = snapshot()
    scenario = next(s for s in catalog if s.id == "omp-native-git-switch-previous-branch")
    task = next(row for row in manifest["included"] if row["id"] == scenario.id)
    case = _observation(harness, scenario, task)
    case["comparison"] = binding(manifest, task)
    assert score(case)["outcome"] == "pass"
    for sequence in [case["guard_rows"], case["transcript"]["calls"]]:
        sequence.insert(0, sequence.pop())
    assert score(case)["outcome"] == "not-exercised"


def test_a_dead_worker_is_its_own_cases_error_and_the_lane_goes_on(tmp_path, monkeypatch):
    first, second = "omp-native-rg-absent-search-roots", "omp-native-git-switch-previous-branch"
    output, root, sha = tmp_path / "report", tmp_path / "private", "a" * 40
    root.mkdir()
    monkeypatch.setattr(Harness, "executable", lambda *args: "example")
    monkeypatch.setattr(Harness, "version", lambda *args: "example/1")
    monkeypatch.setattr(suite, "source_identity", lambda *args: {})
    monkeypatch.setattr(suite, "create_run_root", lambda *args: root)
    monkeypatch.setattr(
        suite.probe,
        "_probe_native_identity",
        lambda: (None, SimpleNamespace(sha256="b" * 64), SimpleNamespace(build_sha=sha, runtime_version="test")),
    )

    class Worker:
        def __init__(self, name, *args, **kwargs):
            self.name = name

        def poll(self):
            return 0

        def collect(self):
            if self.name == first:
                raise CaseWorkerDiedError(first, 1, "the fixture's git command timed out")
            case = {
                "id": self.name,
                "scenario_id": self.name,
                "expectation": "allow",
                "assessment": {"outcome": "pass", "reason": "done"},
                "guard_observations": [],
            }
            (output / "cases" / f"{self.name}.json").write_text(json.dumps(case))
            return case

        def terminate(self):
            pass

        def kill(self):
            pass

    monkeypatch.setattr(suite, "SubprocessCaseWorker", Worker)
    report = suite.run_harness_suite(
        harness="claude-code", expected_source_sha=sha, output=output, selected_ids=[first, second], jobs=2
    )
    assert report["pass"] is False
    assert report["outcomes"] == {"pass": 1, "harness-error": 1}
    case = json.loads((output / "cases" / f"{first}.json").read_text())
    assert case["assessment"] == worker_death_assessment(1)
    assert case["worker_exit"] == {"returncode": 1, "stderr_tail": "the fixture's git command timed out"}
