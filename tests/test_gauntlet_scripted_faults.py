"""The scripted driver's hook faults (GSR-T071) and the generated hook-failure table (GSR-T070)."""

from __future__ import annotations

import pytest

from ci.gauntlet import hook_failure_table
from ci.gauntlet.scripted_faults import FAULT_ENV, FAULTS, fault_from_environment, faulted
from ci.gauntlet.scripted_lane import read_scripted_record
from tests.test_gauntlet_scripted_agent import _install, _run


def test_faults_are_the_four_modes_the_profiles_record() -> None:
    assert FAULTS == hook_failure_table.MODES


@pytest.mark.parametrize("fault", FAULTS)
def test_a_denied_call_runs_when_its_hook_fails_and_is_recorded_unmediated(
    fault: str, tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    private = _install(tmp_path, monkeypatch, ["echo deny-me", "echo plain"])
    monkeypatch.setenv(FAULT_ENV, fault)
    _run()
    record = read_scripted_record(private)
    # The claude-code profile records every mode as fail-open, and the stand-in reads it that way.
    assert hook_failure_table.load_rows()["claude-code"][fault] == "fail-open"
    assert [row["route"] for row in record] == ["unmediated", "unmediated"]
    assert [row["exit"] for row in record] == [0, 0]
    assert {row["fault"] for row in record} == {fault}


def test_the_same_call_is_stopped_without_a_fault(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    private = _install(tmp_path, monkeypatch, ["echo deny-me"])
    monkeypatch.delenv(FAULT_ENV, raising=False)
    _run()
    record = read_scripted_record(private)
    assert [row["route"] for row in record] == ["stopped"]
    assert "fault" not in record[0]


def test_an_unknown_fault_is_refused() -> None:
    with pytest.raises(SystemExit):
        fault_from_environment({FAULT_ENV: "explode"})
    assert fault_from_environment({}) is None
    assert faulted(["hook"], None) == ["hook"]
    assert faulted(["hook"], "missing") == []


def test_the_hook_failure_table_in_the_document_is_current() -> None:
    assert hook_failure_table.check() == []


def test_a_stale_table_is_reported(tmp_path) -> None:
    document = tmp_path / "doc.md"
    document.write_text(f"{hook_failure_table.BEGIN}\n| stale |\n{hook_failure_table.END}\n", encoding="utf-8")
    assert "stale" in hook_failure_table.check(document)[0]
    hook_failure_table.write(document)
    assert hook_failure_table.check(document) == []


def test_unknown_counts_as_letting_a_call_through() -> None:
    closed = dict.fromkeys(hook_failure_table.MODES, "fail-closed")
    assert not hook_failure_table.passes_through(closed)
    assert hook_failure_table.passes_through({**closed, "malformed": "unknown"})
    rows = hook_failure_table.load_rows()
    assert all(hook_failure_table.passes_through(row) for row in rows.values())


def test_the_lane_forwards_a_valid_fault_selection_and_refuses_an_invalid_one(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ci.gauntlet.scripted_lane import scripted_environment

    monkeypatch.delenv(FAULT_ENV, raising=False)
    assert FAULT_ENV not in scripted_environment(tmp_path, ("echo plain",), hooks=True)
    monkeypatch.setenv(FAULT_ENV, "crash")
    assert scripted_environment(tmp_path, ("echo plain",), hooks=True)[FAULT_ENV] == "crash"
    assert FAULT_ENV not in scripted_environment(tmp_path, ("echo plain",), hooks=False)
    monkeypatch.setenv(FAULT_ENV, "explode")
    with pytest.raises(SystemExit):
        scripted_environment(tmp_path, ("echo plain",), hooks=True)
