"""Smoke and contract tests for the Repair-Storm load & fault emulation suite."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from tests.reliability.repair_storm.fixtures import build_bloated_store, profile_config
from tests.reliability.repair_storm.run_emulator import main as run_emulator_main
from tests.reliability.repair_storm.scenarios import run_all_scenarios


def test_ci_profile_fixture_populates_all_bloat_tables(tmp_path: Path) -> None:
    cfg = profile_config("ci")
    stats = build_bloated_store(tmp_path / ".hol-guard", profile="ci")
    assert stats.db_path.is_file()
    assert stats.db_bytes > 0
    assert stats.command_activity_rows == cfg.command_activity_rows
    assert stats.native_receipt_rows == cfg.native_receipt_rows
    assert stats.acked_outbox_rows == cfg.acked_outbox_rows
    assert stats.aged_pending_approvals == cfg.aged_pending_approvals
    with sqlite3.connect(str(stats.db_path)) as conn:
        assert conn.execute("select count(*) from command_activity").fetchone()[0] == cfg.command_activity_rows
        assert (
            conn.execute("select count(*) from native_hook_decision_receipts").fetchone()[0] == cfg.native_receipt_rows
        )
        acked_query = "select count(*) from guard_review_outbox_events where acknowledged_at is not null"
        assert conn.execute(acked_query).fetchone()[0] == cfg.acked_outbox_rows
        assert (
            conn.execute("select count(*) from approval_requests where status = 'pending'").fetchone()[0]
            == cfg.aged_pending_approvals
        )


def test_repair_storm_emulator_runs_selected_scenarios_deterministically(tmp_path: Path) -> None:
    results = run_all_scenarios(profile="ci", selected=["S2", "S3", "S5"])
    assert [item.scenario_id for item in results] == ["S2", "S3", "S5"]
    for item in results:
        assert item.elapsed_ms >= 0.0
        assert isinstance(item.metrics, dict)
        assert item.metrics

    report_path = tmp_path / "report.json"
    exit_code = run_emulator_main(["--profile", "ci", "--scenarios", "S2", "S5", "--output", str(report_path)])
    assert exit_code == 0
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    assert payload["profile"] == "ci"
    assert [entry["scenario_id"] for entry in payload["results"]] == ["S2", "S5"]
