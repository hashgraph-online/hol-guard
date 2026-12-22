from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.hook_removal import removal_post_state, remove_all_guard_hooks
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_guard_hook_removal import GUARD_COMMAND, USER_COMMAND, _claude_settings, _context


def test_packaged_native_removal_updates_the_store_and_preserves_the_backup(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.hook_removal_sweep import supports_removal_controller
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-hook-removal-recovery-report-v1", allow_bundled_helper=True):
        pytest.skip("runtime does not support native removal control")
    assert supports_removal_controller()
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
