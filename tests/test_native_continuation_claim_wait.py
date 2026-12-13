"""A competing continuation can observe the winner without a resident lane."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from threading import Thread

from codex_plugin_scanner.guard.continuation_contract import ContinuationOffer
from codex_plugin_scanner.guard.continuation_payload import offer_hash
from codex_plugin_scanner.guard.native_continuation_authority import wait_for_claim_result
from codex_plugin_scanner.guard.store import GuardStore

NOW = "2026-10-29T01:00:00+00:00"


def test_native_claim_wait_observes_a_new_commit_and_retains_action_binding(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "claim-wait")
    offer = ContinuationOffer(
        correlation_id="gcr_00000000-0000-4000-8000-000000000001",
        harness="pi",
        capability="retry-only",
        original_hook_attached=False,
    )
    binding = offer_hash(offer)

    def settle() -> None:
        time.sleep(0.06)
        with sqlite3.connect(store.path) as connection:
            connection.execute(
                "insert into guard_request_resumes (request_id, harness, strategy, status, created_at, updated_at, "
                "continuation_capability, continuation_action, continuation_status, continuation_completed_at, "
                "continuation_evidence_json, continuation_offer_hash) values "
                "('competing-claim', 'pi', 'manual-only', 'pending', ?, ?, 'retry-only', 'block', "
                "'blocked_not_resumed', ?, '[{\"evidenceId\":\"winner-evidence\"}]', ?)",
                (NOW, NOW, NOW, binding),
            )

    writer = Thread(target=settle)
    writer.start()
    try:
        answered, result = wait_for_claim_result(
            store.guard_home, store.path, "competing-claim", offer, "block", deadline=time.monotonic() + 1.0
        )
    finally:
        writer.join()
    assert answered and result is not None and result.evidence_id == "winner-evidence"

    assert wait_for_claim_result(
        store.guard_home, store.path, "competing-claim", offer, "allow_once", deadline=time.monotonic() + 1.0
    ) == (True, None)
