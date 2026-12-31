from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.hook_removal import removal_post_state, remove_all_guard_hooks
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_guard_hook_removal import GUARD_COMMAND, USER_COMMAND, _claude_settings, _context


def test_dashboard_removal_requires_a_new_authenticator_code(tmp_path: Path) -> None:
    from datetime import datetime, timezone
    from time import time

    from codex_plugin_scanner.guard import repair_api
    from codex_plugin_scanner.guard.approval_gate import ApprovalGateError
    from tests.guard_totp_support import totp_code_at_counter
    from tests.test_guard_approval_gate import _enable_gate, _enable_totp

    context = _context(tmp_path)
    store = GuardStore(context.guard_home)
    settings = context.home_dir / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text(json.dumps(_claude_settings()))
    original = settings.read_bytes()
    _enable_gate(store)
    previous = int(time()) // 30 - 1
    secret = _enable_totp(store, now=datetime.fromtimestamp(previous * 30 + 29, timezone.utc).isoformat())

    def remove(counter: int) -> dict[str, object]:
        code = totp_code_at_counter(secret=secret, counter=counter)
        return repair_api.removal_request(
            store,
            {"confirm": repair_api.REMOVE_CONFIRMATION, "approval_totp_code": code},
            home_dir=context.home_dir,
            workspace_dir=context.workspace_dir,
        )

    with pytest.raises(ApprovalGateError) as error:
        remove(previous)
    assert error.value.code == "approval_gate_totp_invalid"
    assert settings.read_bytes() == original
    assert remove(int(time()) // 30)["status"] == "removed"
    assert GUARD_COMMAND not in settings.read_text() and USER_COMMAND in settings.read_text()


def test_removal_rechecks_the_exact_grant_before_touching_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import argparse
    import secrets
    from io import StringIO

    from codex_plugin_scanner.cli import main
    from codex_plugin_scanner.guard.approval_gate import update_settings
    from codex_plugin_scanner.guard.cli.commands_lifecycle_gate import enforce_lifecycle_gate
    from codex_plugin_scanner.guard.cli.commands_remove_hooks import run_hook_removal
    from tests.test_guard_hook_removal import _remove_args

    context = _context(tmp_path)
    guard_home = context.guard_home
    settings = context.home_dir / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text(json.dumps(_claude_settings()))
    original = settings.read_bytes()
    store = GuardStore(guard_home)
    args = argparse.Namespace(json=True)
    password = secrets.token_hex(24)
    update_settings(guard_home, {"enabled": True, "new_password": password, "confirm_password": password})

    def refused() -> None:
        output = StringIO()
        assert run_hook_removal(args, guard_home=guard_home, context=context, store=store, output_stream=output) == 4
        assert json.loads(output.getvalue())["error"] == "approval_gate_required"
        assert settings.read_bytes() == original

    refused()
    monkeypatch.setenv("HOL_GUARD_DESKTOP", "1")
    monkeypatch.setenv("HOL_GUARD_APPROVAL_PASSWORD", password)
    other = argparse.Namespace(guard_command="daemon", daemon_command="stop")
    args._lifecycle_gate_context = enforce_lifecycle_gate(other, guard_home=guard_home)
    assert args._lifecycle_gate_context is not None and args._lifecycle_gate_context.grant is not None
    refused()
    monkeypatch.setenv("HOL_GUARD_APPROVAL_PASSWORD", password)
    assert main(_remove_args(context.home_dir, guard_home, "--json")) == 0
    assert GUARD_COMMAND not in settings.read_text(encoding="utf-8")
    assert USER_COMMAND in settings.read_text(encoding="utf-8")


def test_invalid_start_keeps_managed_and_unmanaged_targets_unknown(tmp_path: Path) -> None:
    from datetime import datetime, timedelta, timezone

    context = _context(tmp_path)
    store = GuardStore(context.guard_home)
    store.set_managed_install("claude-code", True, None, {}, "2026-11-18T00:00:00+00:00")
    revision = store.managed_install_revision()
    # Python permits sub-minute offsets. The native ledger requires RFC 3339.
    invalid = datetime(2026, 12, 20, tzinfo=timezone(timedelta(seconds=1)))
    report = remove_all_guard_hooks(context=context, store=store, now=invalid)
    assert report["status"] == "partial"
    assert store.managed_install_revision() == revision
    rows, remaining = report["harnesses"], report["remaining"]
    assert isinstance(rows, list) and isinstance(remaining, list) and len(rows) > 1
    assert "claude-code" in [row["harness"] for row in rows]
    for row, item in zip(rows, remaining, strict=True):
        assert row["adapter_uninstall"] == "skipped" and "hook_scan_unavailable" in row["reasons"]
        assert ("managed_install" in row["reasons"]) == (row["harness"] == "claude-code")
        assert item == {"harness": row["harness"], "path": "", "hook_count": 0}
    preview = remove_all_guard_hooks(context=context, store=store, dry_run=True)
    assert preview["status"] == "planned" and store.managed_install_revision() == revision
    targets = preview["harnesses"]
    assert isinstance(targets, list) and [row["harness"] for row in targets] == ["claude-code"]


def test_installed_removal_checks_the_fresh_ledger_before_uninstall(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.hook_removal_sweep import (
        _WIRE,
        SweepUnavailableError,
        _runtime,
        checked_targets,
        removal_plan_request,
    )

    context = _context(tmp_path)
    config = context.home_dir / ".claude" / "settings.json"
    config.parent.mkdir()
    config.write_text(json.dumps(_claude_settings()))
    original = config.read_bytes()
    roster = ("claude-code",)
    start = {"source": "default", "now": "2026-12-17T00:00:00+00:00"}
    prepared = _runtime(
        {"op": "preflight", "plan": removal_plan_request(context, roster, set(roster)), "start": start},
        feature=_WIRE["preflight"][1],
    )

    rows = checked_targets(prepared, roster, start)
    assert [row["harness"] for row in rows] == list(roster)
    workflow = prepared["workflow"]
    assert isinstance(workflow, dict)
    for fields in (
        {"entries": []},
        {"results": []},
        {"source": "other"},
        {"now": "2026-12-16T00:00:00+00:00"},
        {"targets": rows * 2},
        {"targets": [{**rows[0], "harness": "cursor"}]},
        {"targets": [{**rows[0], "reasons": ["hook_scan_unavailable"]}]},
        {"targets": [{**rows[0], "hook_count": True}]},
    ):
        with pytest.raises(SweepUnavailableError):
            checked_targets({**prepared, "workflow": {**workflow, **fields}}, roster, start)
    with pytest.raises(SweepUnavailableError):
        checked_targets({**prepared, "receipt_id": ""}, roster, start)
    assert checked_targets(prepared, roster, start) == rows
    assert config.read_bytes() == original
    assert not (context.guard_home / "hook-removal-receipts").exists()


def test_packaged_native_removal_updates_the_store_and_preserves_the_backup(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.hook_removal_sweep import SweepUnavailableError, check_report
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-hook-removal-recovery-report-v1", allow_bundled_helper=True):
        pytest.skip("runtime does not support native removal control")
    assert runtime_offers("native-hook-removal-driver-v1", allow_bundled_helper=True)
    context = _context(tmp_path)
    config = context.home_dir / ".claude" / "settings.json"
    config.parent.mkdir()
    config.write_text(json.dumps(_claude_settings()))
    original = config.read_bytes()
    store = GuardStore(context.guard_home)
    store.set_managed_install("claude-code", True, None, {}, "2026-11-18T00:00:00+00:00")
    revision = store.managed_install_revision()

    report = remove_all_guard_hooks(context=context, store=store)

    assert report["status"] == "removed"
    scope = ["claude-code"]
    assert check_report(report, scope, False)
    interrupted = {**report, "status": "partial", "outcome_unconfirmed": True}
    for recovery in (False, True):
        assert not check_report(interrupted, scope, recovery)
        assert not check_report(interrupted, [*scope, "cursor"], recovery)
        with pytest.raises(SweepUnavailableError):
            check_report(interrupted, ["cursor", *scope], recovery)
    with pytest.raises(SweepUnavailableError):
        check_report(report, scope, True)
    with pytest.raises(SweepUnavailableError):
        check_report(report, [*scope, "cursor"], False)
    assert check_report(report, scope, False)
    receipt_dir = context.guard_home / "hook-removal-receipts"
    assert {path.suffix for path in receipt_dir.iterdir()} == {".attempt", ".retired"}
    assert report["remaining"] == []
    assert store.managed_install_revision() == revision + 1
    assert store.list_managed_installs()[0]["active"] is False
    journal = context.guard_home / "managed/codex/authority-mutations.jsonl"
    events = [json.loads(line) for line in journal.read_text().splitlines()]
    uninstall = [event for event in events if event["actor"] == "managed.uninstall"]
    assert uninstall[0]["operation"] == "begin"
    assert uninstall[-1]["operation"] == "committed"
    assert uninstall[0]["operation_id"] == uninstall[-1]["operation_id"]
    assert GUARD_COMMAND not in config.read_text()
    assert USER_COMMAND in config.read_text()
    if runtime_offers("native-hook-removal-post-state-v1", allow_bundled_helper=True):
        assert removal_post_state(context, store) == {"remaining_harnesses": [], "clean": True}
    backups = report["backups"]
    assert isinstance(backups, list) and len(backups) == 1
    copy = Path(str(backups[0]["backup_path"]))
    assert copy.read_bytes() == original
    records = list(copy.parent.glob(".recovery-*.json"))
    assert len(records) == 1
    mapping = json.loads(records[0].read_text())
    assert mapping["original_path"] == str(config)
    assert mapping["backup_path"] == str(copy)

    # Both preflight modes must recognize the fresh empty scan. Neither
    # should dispatch a second uninstall or replace the original backup.
    settled = config.read_bytes()
    settled_revision = store.managed_install_revision()
    for dry_run in (True, False):
        repeated = remove_all_guard_hooks(context=context, store=store, dry_run=dry_run)
        assert repeated["status"] == "nothing_to_remove"
        assert repeated["dry_run"] is dry_run and repeated["harnesses"] == []
        assert repeated["removed_hook_count"] == 0
        assert store.managed_install_revision() == settled_revision
        assert config.read_bytes() == settled and copy.read_bytes() == original
        assert list(copy.parent.glob(".recovery-*.json")) == records
