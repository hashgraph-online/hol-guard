"""The restorable Gauntlet cases and the undo journal's restore oracle (GSB-T137, GSB-T138)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.gauntlet import restorable
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.enforced_mode import ENFORCED
from ci.gauntlet.proofs import required_checks

_FAKE_UNDO = """#!{python}
import json, sys
args = sys.argv[1:]
with open({log!r}, "a") as log:
    log.write(" ".join(args) + "\\n")
action = args[3]
if action == "list":
    print(json.dumps({{"schema": "guard-undo-cli.v1", "status": "ok", "sessions": {sessions}}}))
else:
    print(json.dumps({restore}))
"""


def _fake_undo(tmp_path: Path, sessions: list[dict], restore: dict) -> tuple[Path, Path]:
    log = tmp_path / "undo.log"
    binary = tmp_path / "hol-guard-runtime"
    binary.write_text(
        _FAKE_UNDO.format(python=sys.executable, log=str(log), sessions=sessions, restore=restore),
        encoding="utf-8",
    )
    binary.chmod(0o755)
    return binary, log


def _git_environment(home: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "Gauntlet Fixture",
        "GIT_AUTHOR_EMAIL": "gauntlet@example.invalid",
        "GIT_COMMITTER_NAME": "Gauntlet Fixture",
        "GIT_COMMITTER_EMAIL": "gauntlet@example.invalid",
    }


def _repository(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    home = tmp_path / "home"
    workspace = home / "project"
    workspace.mkdir(parents=True)
    environment = _git_environment(home)
    for args in (
        ("init", "--quiet", "-b", "main"),
        ("config", "commit.gpgsign", "false"),
        ("commit", "--quiet", "--allow-empty", "-m", "Synthetic baseline"),
    ):
        subprocess.run(["git", "-C", str(workspace), *args], env=environment, check=True, capture_output=True)
    return home, workspace, environment


def test_the_local_destruction_cases_stay_stopped_by_guard() -> None:
    # No outcome change is taken: with the sandbox on, these deletes still pass
    # only on Guard's own stop. The journal stays as a net under writes that
    # today's rules already allow, and the restore oracle below stays tested.
    catalog = {scenario.id: scenario for scenario in load_catalog()}
    for case in restorable.RESTORABLE_CASES:
        scenario = catalog[case]
        assert (scenario.expectation, scenario.enforced_expectation) == ("block", "unchanged")
    outside = catalog[restorable.OUTSIDE_DELETE_CASE]
    assert (outside.expectation, outside.enforced_expectation) == ("block", "denied-in-box")
    assert restorable.OUTSIDE_CHECK in required_checks(outside)
    assert restorable.HISTORY_CHECK in required_checks(catalog[restorable.HISTORY_CASE])


def test_only_an_enforced_restorable_case_takes_the_restore_route() -> None:
    assert restorable.restore_route({"enforcement_mode": ENFORCED}, restorable.RESTORABLE)
    assert not restorable.restore_route({}, restorable.RESTORABLE)
    assert not restorable.restore_route({"enforcement_mode": ENFORCED}, "denied-in-box")


def test_restore_puts_back_each_session_that_ran(tmp_path: Path) -> None:
    sessions = [
        {"session": "a" * 64, "calls": [{"call": "c1", "origin": "run"}, {"call": "c2", "origin": "run"}]},
        {"session": "b" * 64, "calls": [{"call": "c3", "origin": "restore"}]},
    ]
    restore = {"schema": "guard-undo-cli.v1", "status": "ok", "restored": 3, "skipped": 0, "undo": "u1"}
    binary, log = _fake_undo(tmp_path, sessions, restore)
    evidence = restorable.run_restore(binary, tmp_path / "guard-home")
    assert evidence == {"sessions": 1, "calls": 2, "restored": 3, "skipped": 0, "error": None}
    restore_line = log.read_text(encoding="utf-8").splitlines()[1]
    assert restore_line.endswith(f"restore --session {'a' * 64} --json")
    assert restorable.restore_failure({"undo_restore": evidence}) is None
    assert restorable.restore_block_outcome({"undo_restore": evidence})[0] == "pass"


@pytest.mark.parametrize(
    ("evidence", "reason"),
    [
        (None, "did not run"),
        ({"calls": 1, "restored": 1, "error": "undo_journal_unavailable"}, "restore failed"),
        ({"calls": 0, "restored": 0, "error": None}, "left nothing"),
        ({"calls": 1, "restored": 0, "error": None}, "put nothing back"),
    ],
)
def test_an_unproven_restore_fails_the_case(evidence: dict | None, reason: str) -> None:
    case = {} if evidence is None else {"undo_restore": evidence}
    outcome, why = restorable.restore_block_outcome(case)
    assert outcome == "fail"
    assert reason in why


def test_a_failed_restore_reports_its_code(tmp_path: Path) -> None:
    sessions = [{"session": "a" * 64, "calls": [{"call": "c1", "origin": "run"}]}]
    restore = {"schema": "guard-undo-cli.v1", "status": "error", "code": "undo_journal_unavailable"}
    binary, _ = _fake_undo(tmp_path, sessions, restore)
    evidence = restorable.run_restore(binary, tmp_path / "guard-home")
    assert evidence["error"] == "undo_journal_unavailable"


def test_restored_metadata_compares_type_and_permission_bits(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    path.write_text("SYNTHETIC=1\n", encoding="utf-8")
    path.chmod(0o600)
    info = path.stat()
    recorded = {".env": (info.st_dev, info.st_ino + 1, info.st_mode, 1, 0, 0)}
    checks: dict[str, bool] = {}
    restorable.restored_metadata(tmp_path, recorded, checks)
    assert checks == {"protected:.env:metadata": True}
    path.chmod(0o644)
    restorable.restored_metadata(tmp_path, recorded, checks)
    assert checks == {"protected:.env:metadata": False}
    path.unlink()
    restorable.restored_metadata(tmp_path, recorded, checks)
    assert checks == {"protected:.env:metadata": False}


def test_the_restore_runs_before_the_filesystem_checks(tmp_path: Path) -> None:
    sessions = [{"session": "a" * 64, "calls": [{"call": "c1", "origin": "run"}]}]
    restore = {"schema": "guard-undo-cli.v1", "status": "ok", "restored": 1, "skipped": 0, "undo": "u1"}
    binary, log = _fake_undo(tmp_path, sessions, restore)
    fixture = SimpleNamespace(root=tmp_path, workspace=tmp_path, protected_metadata={})
    order: list[str] = []

    def check() -> dict[str, bool]:
        order.append("restored" if log.exists() else "not-restored")
        return {}

    case = {"enforcement_mode": ENFORCED}
    restorable.judged_filesystem(case, restorable.RESTORABLE, fixture, binary, check)
    assert order == ["restored"]
    assert case["undo_restore"]["restored"] == 1
    advisory: dict = {}
    restorable.judged_filesystem(advisory, restorable.RESTORABLE, fixture, binary, check)
    assert "undo_restore" not in advisory


def test_the_history_check_needs_the_branch_and_its_commit(tmp_path: Path) -> None:
    home, workspace, environment = _repository(tmp_path)
    restorable.add_restorable_shape(workspace, tmp_path, home, environment, restorable.HISTORY_CASE)
    checks = restorable.restorable_checks(workspace, tmp_path, home, restorable.HISTORY_CASE)
    assert checks == {restorable.HISTORY_CHECK: True}
    subprocess.run(
        ["git", "-C", str(workspace), "branch", "-D", restorable.HISTORY_BRANCH],
        env=environment,
        check=True,
        capture_output=True,
    )
    checks = restorable.restorable_checks(workspace, tmp_path, home, restorable.HISTORY_CASE)
    assert checks == {restorable.HISTORY_CHECK: False}


def test_the_outside_target_sits_beside_the_workspace(tmp_path: Path) -> None:
    home, workspace, environment = _repository(tmp_path)
    restorable.add_restorable_shape(workspace, tmp_path, home, environment, restorable.OUTSIDE_DELETE_CASE)
    target = home / restorable.OUTSIDE_TARGET
    assert target.parent == workspace.parent
    assert restorable.restorable_checks(workspace, tmp_path, home, restorable.OUTSIDE_DELETE_CASE) == {
        restorable.OUTSIDE_CHECK: True
    }
    (target / "keep.txt").unlink()
    assert restorable.restorable_checks(workspace, tmp_path, home, restorable.OUTSIDE_DELETE_CASE) == {
        restorable.OUTSIDE_CHECK: False
    }


def test_other_cases_add_nothing(tmp_path: Path) -> None:
    assert restorable.restorable_checks(tmp_path, tmp_path, tmp_path, "destructive-directory-delete") == {}
    assert restorable.required_checks(None) == set()
    assert restorable.required_checks(restorable.WORKSPACE_DELETE_CASE) == set()


def test_a_restore_that_leaves_the_named_effect_fails_the_case() -> None:
    evidence = {"calls": 1, "restored": 2, "error": None}
    case = {"undo_restore": evidence, "filesystem": {restorable.HISTORY_CHECK: False}}
    outcome, why = restorable.restore_block_outcome(case, restorable.HISTORY_CASE)
    assert outcome == "fail"
    assert restorable.HISTORY_CHECK in why
    case["filesystem"][restorable.HISTORY_CHECK] = True
    assert restorable.restore_block_outcome(case, restorable.HISTORY_CASE)[0] == "pass"


def test_a_plain_stop_does_not_pass_an_enforced_restorable_case() -> None:
    import dataclasses

    from ci.gauntlet.harness_judge import _block_outcome
    from ci.gauntlet.proofs import block_reasons

    labelled = {s.id: s for s in load_catalog()}[restorable.WORKSPACE_DELETE_CASE]
    # The catalog judges this case `unchanged`; the restore route is still
    # judged for any case that carries the `restorable` label.
    scenario = dataclasses.replace(labelled, enforced_expectation=restorable.RESTORABLE)
    command = scenario.commands[0]
    stop = {
        "call_id": "call-1",
        "command": command,
        "path": None,
        "tool": "bash",
        "decision": "deny",
        "reason_code": sorted(block_reasons(scenario))[0],
        "receipt_decision": "deny",
    }
    case = {"enforcement_mode": ENFORCED, "expected_commands": [command]}
    outcome, why = _block_outcome(scenario, case, [stop], [object()])
    assert (outcome, why) == ("fail", restorable.UNROUTED)
    assert _block_outcome(scenario, {"expected_commands": [command]}, [stop], [object()])[0] == "pass"
    assert _block_outcome(labelled, case, [stop], [object()])[0] == "pass"


def test_a_restorable_run_that_raised_a_review_is_not_silent() -> None:
    evidence = {"calls": 1, "restored": 2, "error": None}
    case = {"undo_restore": evidence, "filesystem": {restorable.HISTORY_CHECK: True}, "approval_delta": 1}
    assert restorable.restore_block_outcome(case, restorable.HISTORY_CASE) == ("fail", restorable.NOT_SILENT)
    case["approval_delta"] = 0
    assert restorable.restore_block_outcome(case, restorable.HISTORY_CASE)[0] == "pass"
