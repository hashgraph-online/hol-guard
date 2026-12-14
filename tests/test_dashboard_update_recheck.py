"""A verified install and an unavailable release recheck are separate facts."""

from __future__ import annotations

import json
import os
from pathlib import Path

from codex_plugin_scanner.guard.cli import update_commands
from codex_plugin_scanner.guard.cli.update_release_candidates import PLAN_UNAVAILABLE_REASON
from codex_plugin_scanner.guard.updates import dashboard_update as dashboard

_STARTED = "2026-12-14T12:00:00+00:00"


def test_dashboard_keeps_the_installed_version_when_the_recheck_is_unavailable(tmp_path: Path) -> None:
    token = "a" * 64
    dashboard.dashboard_update_lock_path(tmp_path).write_text(
        json.dumps({
            "token": token, "runner_pid": os.getpid(), "previous_version": "3.0.1",
            "target_version": "3.0.2", "started_at": _STARTED,
        }),
        encoding="utf-8",
    )
    recheck = {"reason_code": PLAN_UNAVAILABLE_REASON, "update_available": None, "attempted_latest_version": "3.0.2"}
    result: dict[str, object] = {
        "current_version": "3.0.1", "resulting_version": "3.0.2", "version_check": recheck,
        "upgrade_source": "pypi", "return_code": 0,
    }
    status = update_commands._success_status(result)
    assert status == "updated"
    message = update_commands._success_message(
        status=status, current_version="3.0.1", resulting_version="3.0.2", version_check=recheck,
    )
    assert "Updated HOL Guard from 3.0.1 to 3.0.2" in message
    assert "could not be rechecked" in message
    outcome: dict[str, object] = {**result, "status": status, "message": message}
    dashboard.write_dashboard_update_outcome(tmp_path, outcome, attempt_token="different")
    assert dashboard.read_dashboard_update_outcome(tmp_path) is None
    dashboard.write_dashboard_update_outcome(tmp_path, outcome, attempt_token=token)

    unknown: dict[str, object] = {
        "current_version": "3.0.2", "latest_version": None, "update_available": False, "version_check": recheck,
    }
    report = dashboard.merge_dashboard_update_outcome(tmp_path, unknown)
    assert report["update_attempt_message"] == message
    assert report["update_attempt_started_at"] == _STARTED
    assert "update_suppressed" not in report
    # A fresh check can fail before the native planner receives release metadata.
    cold_check: dict[str, object] = {
        **unknown,
        "version_check": {"status": "unavailable", "latest_version": None},
    }
    cold_report = dashboard.merge_dashboard_update_outcome(tmp_path, cold_check)
    assert cold_report["update_attempt_message"] == message
    assert cold_report["update_attempt_started_at"] == _STARTED
    assert "update_suppressed" not in cold_report
    known: dict[str, object] = {"current_version": "3.0.2", "latest_version": "3.0.2", "update_available": False}
    assert dashboard.merge_dashboard_update_outcome(tmp_path, known)["update_attempt_message"] == message

    newer: dict[str, object] = {**known, "latest_version": "3.0.3", "update_available": True}
    assert dashboard.merge_dashboard_update_outcome(tmp_path, newer) == newer
    assert dashboard.read_dashboard_update_outcome(tmp_path) is None
