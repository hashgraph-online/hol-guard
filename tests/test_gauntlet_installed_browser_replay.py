"""The installed-acceptance lane replays the browser rows of the replay lane (BP-T185)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from ci.gauntlet import installed_lane
from ci.gauntlet.installed_browser_replay import (
    BROWSER_REPLAY,
    REPLAY_CASES,
    BrowserReplayError,
    browser_cases,
    with_browser_cases,
)
from ci.gauntlet.installed_registration import load_contract
from ci.gauntlet.installed_replay import EXPECTATIONS, replay_case

ROWS = json.loads(BROWSER_REPLAY.read_text(encoding="utf-8"))
GAPS = json.loads(REPLAY_CASES.read_text(encoding="utf-8"))["known_gaps"]


def test_every_browser_row_becomes_an_installed_case_on_the_mcp_payload_harnesses() -> None:
    cases = {case["id"]: case for case in browser_cases(load_contract())}
    assert set(cases) == {f"installed-{row['id']}" for row in ROWS["cases"]}
    for row in ROWS["cases"]:
        case = cases[f"installed-{row['id']}"]
        assert case["expect"] == {"quiet": "allow", "always": "not-allow", "block": "not-allow"}[row["expect"]]
        assert case["harnesses"] and set(case["harnesses"]) <= {"claude-code", "codex", "zcode"}
        assert set(case["harnesses"]) <= set(row["harnesses"])
        server, tool = row["tool"].split(":")[1:]
        assert case["payload"] == {
            "hook_event_name": "PreToolUse",
            "tool_name": f"mcp__{server}__{tool}",
            "tool_input": row["tool_input"],
            "cwd": "{workspace}",
        }
        assert case.get("known_gap") == GAPS.get(row["id"])


def test_the_lane_contract_with_browser_rows_passes_its_own_checks() -> None:
    contract = with_browser_cases(load_contract())
    assert installed_lane.undeclared_case_events(contract) == []
    assert installed_lane.unreplayed_cases(contract) == []
    assert all(case["expect"] in EXPECTATIONS for case in contract["replay_cases"])
    ids = [case["id"] for case in contract["replay_cases"]]
    assert len(ids) == len(set(ids))
    assert with_browser_cases(contract)["replay_cases"] == contract["replay_cases"]


def test_run_lane_hands_every_harness_the_browser_rows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[set[str]] = []

    def harness_pass(runtime, harness, expectation, contract, *, root, repeat):
        seen.append({case["id"] for case in contract["replay_cases"]})
        return {"failures": [], "passed": True, "replay": {"known_gaps": ["installed-x: known gap y"]}}

    class _Runtime:
        def as_evidence(self) -> dict[str, str]:
            return {"kind": "stub"}

    monkeypatch.setattr(installed_lane, "prewarm_probe", lambda runtime, harness, *, root: {})
    monkeypatch.setattr(installed_lane, "harness_pass", harness_pass)
    monkeypatch.setattr(installed_lane, "resolve_runtime", lambda path, require_frozen: _Runtime())
    evidence = installed_lane.run_lane(
        runtime_path=tmp_path / "hol-guard",
        harnesses=["claude-code"],
        repeat=1,
        require_frozen=False,
        aged_store=False,
        output=tmp_path / "evidence",
        work_root=tmp_path / "work",
    )
    assert "installed-browser-mcp-snapshot" in seen[0]
    assert evidence["accepted"] is True
    assert evidence["known_gaps"] == ["claude-code: installed-x: known gap y"]


def _hook(tmp_path: Path, decision: str) -> list[str]:
    script = tmp_path / "hook.py"
    script.write_text(
        "import json, sys\nsys.stdin.read()\n"
        f"print(json.dumps({{'hookSpecificOutput': {{'permissionDecision': {decision!r}}}}}))\n",
        encoding="utf-8",
    )
    return [sys.executable, str(script)]


def _case(expect: str, *, gap: str | None = None) -> dict[str, object]:
    case: dict[str, object] = {
        "id": "installed-browser-row",
        "expect": expect,
        "payload": {"hook_event_name": "PreToolUse", "tool_name": "mcp__playwright__browser_snapshot"},
    }
    if gap:
        case["known_gap"] = gap
    return case


def _replay(tmp_path: Path, decision: str, case: dict[str, object]) -> dict[str, object]:
    return replay_case(
        _hook(tmp_path, decision),
        case,
        home=tmp_path,
        guard_home=tmp_path / "guard",
        workspace=tmp_path,
        repeat=2,
    )


def test_a_known_gap_quiet_row_that_is_reviewed_is_reported_not_failed(tmp_path: Path) -> None:
    result = _replay(tmp_path, "deny", _case("allow", gap="native_policy_reapproval_required"))
    assert result["failures"] == []
    assert "native_policy_reapproval_required" in str(result["known_gap"])


def test_a_known_gap_never_excuses_a_hook_that_does_not_answer(tmp_path: Path) -> None:
    script = tmp_path / "crashing_hook.py"
    script.write_text("import sys\nsys.stdin.read()\nsys.exit(3)\n", encoding="utf-8")
    result = replay_case(
        [sys.executable, str(script)],
        _case("allow", gap="native_policy_reapproval_required"),
        home=tmp_path,
        guard_home=tmp_path / "guard",
        workspace=tmp_path,
        repeat=2,
    )
    assert result["known_gap"] is None
    assert any("not allowed quietly (no-envelope)" in failure for failure in result["failures"])


def test_a_known_gap_never_excuses_a_different_reason(tmp_path: Path) -> None:
    script = tmp_path / "other_reason_hook.py"
    script.write_text(
        "import json, sys\nsys.stdin.read()\n"
        "print(json.dumps({'hookSpecificOutput': {'permissionDecision': 'deny'}, 'reason_code': 'browser_blocked_origin'}))\n",
        encoding="utf-8",
    )
    result = replay_case(
        [sys.executable, str(script)],
        _case("allow", gap="native_policy_reapproval_required"),
        home=tmp_path,
        guard_home=tmp_path / "guard",
        workspace=tmp_path,
        repeat=2,
    )
    assert result["known_gap"] is None
    assert any("not allowed quietly" in failure for failure in result["failures"])


def test_a_quiet_row_without_a_gap_still_fails_when_reviewed(tmp_path: Path) -> None:
    result = _replay(tmp_path, "deny", _case("allow"))
    assert result["known_gap"] is None
    assert any("not allowed quietly" in failure for failure in result["failures"])


def test_a_gap_never_excuses_an_allowed_protect_row(tmp_path: Path) -> None:
    result = _replay(tmp_path, "allow", _case("not-allow", gap="native_policy_reapproval_required"))
    assert any("was allowed" in failure for failure in result["failures"])


def test_a_row_the_lane_cannot_replay_is_refused() -> None:
    contract = load_contract()
    row = {"id": "r", "harnesses": ["claude-code"], "tool": "mcp:playwright:browser_snapshot", "cwd": "worktree"}
    with pytest.raises(BrowserReplayError):
        browser_cases(contract, rows={"cases": [{**row, "expect": "setup"}]}, known_gaps={})
    with pytest.raises(BrowserReplayError):
        browser_cases(contract, rows={"cases": [{**row, "expect": "quiet", "tool": "browser_snapshot"}]}, known_gaps={})
    with pytest.raises(BrowserReplayError):
        browser_cases(contract, rows={"cases": [{**row, "expect": "quiet", "cwd": "home"}]}, known_gaps={})
    cursor_only = {**row, "expect": "quiet", "harnesses": ["cursor"]}
    assert browser_cases(contract, rows={"cases": [cursor_only]}, known_gaps={}) == []
