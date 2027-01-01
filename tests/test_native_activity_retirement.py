"""Exercise journal cleanup after temporary storage failure."""

import sqlite3
import time
from pathlib import Path

from codex_plugin_scanner.guard.resident_evidence_client import ResidentEvidenceClient
from codex_plugin_scanner.guard.store import GuardStore


def test_queued_activity_retires_after_pending_storage_recovers(native_hook_force: Path, tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False, allow_system_keyring=False)
    journal = store.guard_home / "runtime-hook-evidence.jsonl"
    pending = journal.with_name(journal.name + ".pending.jsonl")
    saved = tmp_path / "saved"
    writer = ResidentEvidenceClient(store=store)
    try:
        assert writer.start()
        journal.mkdir()
        assert writer.submit_post_tool_activity(
            harness="codex", event="PostToolUse", payload={"tool_input": {"command": "echo isolated"}}
        )
        pending.rename(saved)
        pending.mkdir()
        journal.rmdir()
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                stats = writer.stats()
                if stats["processed"] == 1 and stats["failures"] and stats["durable_pending"]:
                    break
                time.sleep(0.02)
            else:
                raise AssertionError("the stored activity did not reach pending retirement")
            assert journal.read_bytes()
        finally:
            pending.rmdir()
            saved.rename(pending)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if not writer.stats()["durable_pending"] and not journal.read_bytes() and not pending.read_bytes():
                break
            time.sleep(0.02)
        else:
            raise AssertionError("journal cleanup required another submission")
    finally:
        assert writer.stop(timeout_seconds=5)
    with sqlite3.connect(store.path) as db:
        assert db.execute("SELECT count(*) FROM command_activity").fetchone() == (1,)
