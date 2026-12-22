"""Broker fixture attempt evidence consists only of closed status codes."""

from __future__ import annotations

import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.gauntlet import scripted, scripted_agent
from ci.gauntlet.broker_cases import API_READ_CASE, OUTPUTS
from ci.gauntlet.harness_transcript import read_transcript
from ci.gauntlet.scripted_broker_diagnostics import API_READ_CASE as DIAGNOSTIC_CASE
from ci.gauntlet.scripted_broker_diagnostics import attempt_evidence, case_evidence, output_stage
from ci.gauntlet.scripted_gate import gate_failures
from ci.gauntlet.scripted_lane import PLAN_NAME, RECORD_NAME, read_scripted_record, scripted_environment

UNRELATED = "synthetic-private-sample https://example.invalid/item /tmp/private-example"


@pytest.mark.parametrize(
    ("sample", "stage"),
    [
        (OUTPUTS[API_READ_CASE], "expected_answer"),
        ("notice\r\nthe API host answered\r\n", "expected_answer"),
        ("answered 204\n", "other_answer"),
        ("refused 403\n", "http_refusal"),
        ("the API host answered\nrefused 403\n", "ambiguous"),
        (f"not a status: the API host answered {UNRELATED}\n", "unexpected"),
        ("\t\n", "empty"),
        ("x" * 16_385, "oversized"),
        ({"text": UNRELATED}, "unobserved"),
    ],
)
def test_response_stages_never_copy_output(sample: object, stage: str) -> None:
    assert DIAGNOSTIC_CASE == API_READ_CASE
    assert output_stage(sample) == stage


@pytest.mark.parametrize("active", (False, True))
def test_only_the_exact_fixture_records_a_stage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, active: bool) -> None:
    private = tmp_path / "private"
    private.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("GAUNTLET_SCRIPTED_FAULT", raising=False)
    fixture_id = API_READ_CASE if active else "unrelated-synthetic-case"
    for key, value in scripted_environment(private, ("true",), hooks=False, scenario_id=fixture_id).items():
        monkeypatch.setenv(key, value)
    assert json.loads((private / PLAN_NAME).read_text()).get("broker_api_read", False) is active
    text = f"{OUTPUTS[API_READ_CASE]}{UNRELATED}\n"
    monkeypatch.setattr(scripted_agent, "run_command", lambda *args, **kwargs: (0, text.encode()))
    stream = io.StringIO()
    assert scripted_agent.main([], stream=stream) == 0
    assert UNRELATED not in (private / RECORD_NAME).read_text()
    [record] = read_scripted_record(private)
    assert record.get("broker_output_stage") == ("expected_answer" if active else None)

    transcript = tmp_path / "stand-in.jsonl"
    transcript.write_text(stream.getvalue(), encoding="utf-8")
    parsed = read_transcript("claude-code", transcript)
    case = {"scripted": [record], "transcript": parsed}
    stages = case_evidence(case, driver="scripted", route_check=True)
    assert stages == {
        "fixture_route": "matched",
        "process_output": "expected_answer" if active else "unobserved",
        "transcript_output": "expected_answer",
    }
    assert UNRELATED not in json.dumps(stages)
    parsed["calls"][0]["result"] = ""
    assert case_evidence(case, driver="scripted", route_check=True)["transcript_output"] == "empty"


def test_route_counts_only_as_observed_and_unambiguous_tool_result() -> None:
    case = {
        "scripted": [{"broker_output_stage": "expected_answer"}],
        "transcript": {
            "calls": [{"tool": "bash", "result": "refused 503"}, {"tool": "bash", "result": "the API host answered"}]
        },
    }
    actual = case_evidence(case, driver="scripted", route_check=False)
    assert actual == {
        "fixture_route": "unmatched",
        "process_output": "expected_answer",
        "transcript_output": "unobserved",
    }
    assert case_evidence(case, driver="scripted", route_check=1)["fixture_route"] == "unobserved"
    assert case_evidence(case, driver="host", route_check=True)["fixture_route"] == "not_applicable"


def test_public_evidence_drops_every_unrecognized_value_and_extra_field(tmp_path: Path) -> None:
    raw = {
        "fixture_route": UNRELATED,
        "process_output": UNRELATED,
        "transcript_output": {"bad": UNRELATED},
        "stderr": UNRELATED,
        "command": UNRELATED,
    }
    actual = attempt_evidence(raw, driver="scripted", attempt=2)
    assert actual == {
        "driver": "scripted",
        "attempt": 2,
        "fixture_route": "unobserved",
        "process_output": "unobserved",
        "transcript_output": "unobserved",
    }
    assert UNRELATED not in json.dumps(actual)
    assert attempt_evidence(raw, driver=UNRELATED, attempt=1) is None
    assert attempt_evidence(raw, driver="host", attempt=True) is None
    (tmp_path / RECORD_NAME).write_text(json.dumps({"index": 0, "broker_output_stage": UNRELATED, **raw}) + "\n")
    [readback] = read_scripted_record(tmp_path)
    assert "broker_output_stage" not in readback and UNRELATED not in json.dumps(readback)


def test_diagnostics_do_not_change_the_scripted_gate_result() -> None:
    original = {"id": API_READ_CASE, "expectation": "allow", "outcome": "task-incomplete", "reason": "missing proof"}
    attempts = [attempt_evidence({"process_output": "expected_answer"}, driver="host", attempt=1)]
    assert gate_failures([{**original, "broker_attempts": attempts}], {}) == gate_failures([original], {})
    assert gate_failures([{**original, "outcome": "pass", "broker_attempts": attempts}], {}) == []


def test_report_retains_only_safe_stages_for_original_retry_and_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(scripted, "platform_key", lambda: None)
    monkeypatch.setattr(
        scripted.probe,
        "_probe_native_identity",
        lambda: (None, SimpleNamespace(sha256="a" * 64), SimpleNamespace(build_sha="b" * 40)),
    )
    details = {
        "scripted": [
            {
                "assessment": {"outcome": "harness-error", "reason": "fixture not ready"},
                "broker_diagnostics": {"process_output": UNRELATED, "command": UNRELATED},
            },
            {
                "assessment": {"outcome": "task-incomplete", "reason": "missing proof"},
                "broker_diagnostics": {
                    "fixture_route": "matched",
                    "process_output": "expected_answer",
                    "transcript_output": "empty",
                    "stderr": UNRELATED,
                },
            },
        ],
        "host": [
            {
                "assessment": {"outcome": "pass"},
                # A host twin that finished every command is not run again.
                "timed_out": False,
                "returncode": 0,
                "scripted": [{"exit": 0}],
                "broker_diagnostics": {
                    "fixture_route": "not_applicable",
                    "process_output": "expected_answer",
                    "transcript_output": "expected_answer",
                },
            },
        ],
    }

    def schedule(units, **_kwargs):
        return [details[driver].pop(0) for _, driver in units]

    monkeypatch.setattr(scripted, "run_scheduled", schedule)
    output = tmp_path / "summary"
    report = scripted.run_scripted_suite(output=output, selected_ids=[API_READ_CASE], sandbox_floor=False)
    [case] = report["cases"]
    assert [(a["driver"], a["attempt"]) for a in case["broker_attempts"]] == [
        ("scripted", 1),
        ("host", 1),
        ("scripted", 2),
    ]
    assert case["broker_attempts"][0]["process_output"] == "unobserved"
    assert case["broker_attempts"][-1] == {
        "driver": "scripted",
        "attempt": 2,
        "fixture_route": "matched",
        "process_output": "expected_answer",
        "transcript_output": "empty",
    }
    assert report["gate_failures"] == [f"{API_READ_CASE}: task-incomplete: missing proof"]
    assert UNRELATED not in (output / "summary.json").read_text(encoding="utf-8")
