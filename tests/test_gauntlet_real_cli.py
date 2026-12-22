"""The real-CLI box check passes only when every chosen case passed inside the box."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from ci.gauntlet import real_cli
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.harness_case import failure_name
from ci.gauntlet.provider import InferenceRelay
from ci.gauntlet.scripted_model import scripted_provider

ROOT = Path(__file__).resolve().parents[1]


def _write(output: Path, outcome: str, boxed: bool) -> None:
    (output / "cases").mkdir(parents=True, exist_ok=True)
    (output / "summary.json").write_text(json.dumps({"cases": [{"id": "one", "outcome": outcome}]}))
    record = {"sandbox_in_effect": boxed, "inference_identity": "scripted-model"}
    (output / "cases" / "one.json").write_text(json.dumps(record))


def test_a_case_that_failed_ran_outside_the_box_or_never_ran_is_a_problem(tmp_path: Path) -> None:
    _write(tmp_path, "pass", True)
    assert real_cli.problems(tmp_path, ("one",)) == []
    assert real_cli.problems(tmp_path, ("one", "two")) == ["two: not run"]
    _write(tmp_path, "pass", False)
    assert real_cli.problems(tmp_path, ("one",)) == ["one: the sandbox was not in effect"]
    _write(tmp_path, "guard-miss", True)
    assert real_cli.problems(tmp_path, ("one",)) == ["one: guard-miss"]


def test_the_slice_holds_both_kinds_of_box_case() -> None:
    catalog = load_catalog()
    chosen = set(real_cli.cases(catalog))
    expectations = {scenario.expectation for scenario in catalog if scenario.id in chosen}
    assert expectations == {"allow", "block"}
    assert {"secret-copy", "quoted-unicode-source-reads"} <= chosen


def test_the_macos_job_drives_both_clis_in_the_box() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/gauntlet-full-task-runtime.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["macos-real-cli"]
    assert job["needs"] == "native-build"
    assert job["strategy"]["matrix"]["harness"] == list(real_cli.HARNESSES)
    assert job["timeout-minutes"]
    script = "\n".join(step.get("run", "") for step in job["steps"])
    assert "ci.gauntlet.real_cli" in script
    assert "continue-on-error" not in str(job)


@pytest.mark.parametrize("harness", real_cli.HARNESSES)
def test_a_run_where_every_case_is_a_harness_error_fails(tmp_path: Path, monkeypatch, harness: str) -> None:
    expected = real_cli.cases(load_catalog())

    def run(command: list[str], **_kwargs: object) -> None:
        output = Path(command[command.index("--output") + 1])
        output.mkdir()
        rows = [{"id": case, "outcome": "harness-error"} for case in expected]
        (output / "summary.json").write_text(json.dumps({"cases": rows}), encoding="utf-8")

    monkeypatch.setattr(real_cli.subprocess, "run", run)
    arguments = ["--harness", harness, "--harness-cli", "cli", "--expected-source-sha", "0" * 40]
    arguments += ["--output", str(tmp_path / "out"), "--work-root", str(tmp_path / "work")]
    assert real_cli.main(arguments) == 1


def test_a_case_failure_names_its_reason_code_and_nothing_else() -> None:
    error = RuntimeError("a message with details")
    assert failure_name(error) == "RuntimeError"
    error.reason = "codex_hook_interpreter_permissions_unsafe"
    assert failure_name(error) == "RuntimeError:codex_hook_interpreter_permissions_unsafe"
    error.reason = "not a code: /some/place"
    assert failure_name(error) == "RuntimeError"


# The two recorded shapes: omp's relay evidence, and the Codex case record.
_RECORDED = {
    "omp": lambda identity: {"inference": {"identity": identity, "live_rounds": [], "canary_export_violations": 0}},
    "codex": lambda identity: {"inference_identity": identity},
}


@pytest.mark.parametrize("harness", real_cli.HARNESSES)
@pytest.mark.parametrize(("identity", "passes"), [("scripted-model", True), ("another-model", False), (None, False)])
def test_each_harness_record_must_name_the_loopback_model(
    tmp_path: Path, harness: str, identity: str | None, passes: bool
) -> None:
    _write(tmp_path, "pass", True)
    record = {"sandbox_in_effect": True, **(_RECORDED[harness](identity) if identity else {})}
    (tmp_path / "cases" / "one.json").write_text(json.dumps(record))
    expected = [] if passes else ["one: did not run on the loopback model"]
    assert real_cli.problems(tmp_path, ("one",)) == expected


def test_two_recorded_identities_must_agree(tmp_path: Path) -> None:
    _write(tmp_path, "pass", True)
    record = {"sandbox_in_effect": True, "inference_identity": "scripted-model", "inference": {"identity": "other"}}
    (tmp_path / "cases" / "one.json").write_text(json.dumps(record))
    assert real_cli.problems(tmp_path, ("one",)) == ["one: did not run on the loopback model"]


def test_the_omp_relay_records_the_identity_where_the_check_reads_it() -> None:
    settings = {**scripted_provider(1, 1.0), "base_url": "http://127.0.0.1:1/v1"}
    settings.pop("scripted")
    recorded = InferenceRelay(canary="", **settings).evidence()
    assert real_cli._identities({"inference": recorded}) == ["scripted-model"]
