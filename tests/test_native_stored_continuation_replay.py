"""Stored continuation projections for current and mixed-version residents."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.continuation_contract import ContinuationOffer
from codex_plugin_scanner.guard.continuation_runtime import _stored_continuation_replay
from codex_plugin_scanner.guard.native_continuation_authority import offer_hash
from codex_plugin_scanner.guard.store import GuardStore

_FROZEN_CORRELATION = "gcr_00000000-0000-4000-8000-000000000001"


def _frozen_block(store: GuardStore, wait_deadline: str, binding: str) -> tuple[dict[str, object], ContinuationOffer]:
    retry_only = ContinuationOffer(
        correlation_id=_FROZEN_CORRELATION,
        harness="codex",
        capability="retry-only",
        original_hook_attached=False,
    )
    snapshot = {
        "capability": "suspended-response",
        "correlationId": _FROZEN_CORRELATION,
        "hookAttached": True,
        "opaqueTargetId": None,
        "waitDeadline": wait_deadline,
    }
    completed = "2026-10-29T03:15:15+02:00"
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "insert into guard_request_resumes (request_id, harness, strategy, status, created_at, updated_at, "
            "continuation_capability, continuation_action, continuation_status, continuation_completed_at, "
            "continuation_evidence_json, continuation_offer_hash) values "
            "('frozen-block', 'codex', 'manual-only', 'pending', ?, ?, 'suspended-response', 'block', "
            "'blocked_not_resumed', ?, ?, ?)",
            (completed, completed, completed, json.dumps([{"evidenceId": "evidence-frozen-block"}]), binding),
        )
    return {"continuation_snapshot": snapshot}, retry_only


@pytest.mark.parametrize("reply", ["store-projection", "deadline-only", "older-resident"])
@pytest.mark.parametrize(
    ("stored_deadline", "canonical_deadline", "legacy_json"),
    [
        ("2026-10-29T03:15:00+02:00", "2026-10-29T03:15:00+02:00", False),
        ("20261029T031500+0200", "2026-10-29T03:15:00+02:00", True),
        ("2026-W44-03:15:00+02:00", "2026-10-26T03:15:00+02:00", True),
        ("2026-W44-4T03:15:00+02:00:24.123", "2026-10-29T03:15:00+02:00:24.123000", True),
    ],
)
def test_a_frozen_deadline_keeps_its_offset_when_the_block_is_replayed(
    tmp_path: Path,
    native_context_digest: Path,
    monkeypatch: pytest.MonkeyPatch,
    reply: str,
    stored_deadline: str,
    canonical_deadline: str,
    legacy_json: bool,
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    recorded = ContinuationOffer(
        correlation_id=_FROZEN_CORRELATION,
        harness="codex",
        capability="suspended-response",
        original_hook_attached=True,
        wait_deadline=datetime.fromisoformat(canonical_deadline),
    )
    binding = offer_hash(recorded)
    request_row, retry_only = _frozen_block(store, stored_deadline, binding)
    if legacy_json:
        request_row = {"continuation_snapshot_json": json.dumps(request_row["continuation_snapshot"])}
    if reply == "older-resident":
        monkeypatch.setattr(
            store, "get_request_continuation_replay", lambda request_id, _: store.get_request_resume(request_id)
        )
    elif reply == "deadline-only":
        read_plan = store.get_request_continuation_replay

        def deadline_only(request_id: str, replay: Mapping[str, object]) -> dict[str, object]:
            response = read_plan(request_id, replay)
            assert response is not None
            plan = response["replay_plan"]
            assert isinstance(plan, dict)
            plan.pop("frozen_offer", None)
            return response

        monkeypatch.setattr(store, "get_request_continuation_replay", deadline_only)
    else:

        def unexpected_fallback(*_args: object) -> None:
            pytest.fail("The store must return the replay projection in its first reply.")

        monkeypatch.setattr(
            "codex_plugin_scanner.guard.continuation_runtime.native_runner_authority", unexpected_fallback
        )

    frozen, frozen_hash, replay = _stored_continuation_replay(
        store, "frozen-block", offer=retry_only, action="block", request_row=request_row
    )

    assert replay is not None
    assert frozen == recorded
    assert frozen_hash == binding
    assert replay.evidence_id == "evidence-frozen-block"


@pytest.mark.parametrize("deadline", ["not-a-time", "2026-10-29T03:15:00"])
def test_a_frozen_deadline_that_cannot_be_read_declines_the_replay(
    tmp_path: Path, native_context_digest: Path, deadline: str
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    request_row, retry_only = _frozen_block(store, deadline, "sha256:" + "0" * 64)

    selected, selected_hash, replay = _stored_continuation_replay(
        store, "frozen-block", offer=retry_only, action="block", request_row=request_row
    )
    assert selected == retry_only
    assert selected_hash == offer_hash(retry_only)
    assert replay is None
