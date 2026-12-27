"""The workspace fix proposal rows are read and written by the native store."""

from __future__ import annotations

import base64
import hashlib
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.guard import workspace_assessment_fix_proposals as fixes
from codex_plugin_scanner.guard import workspace_assessment_store as assessments
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable, _unavailable


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


KEYS = assessments.WorktreeKeys(_digest("codebase"), _digest("worktree"))


class _Store:
    """Answers each native store call in order and records it."""

    def __init__(self, answers: list[object]) -> None:
        self.answers = iter(answers)
        self.calls: list[tuple[str, dict[str, object]]] = []

    def _native_store_call(self, method: str, args: dict[str, object], **_kwargs: Any) -> object:
        self.calls.append((method, dict(args)))
        answer = next(self.answers)
        if isinstance(answer, Exception):
            raise answer
        return answer


def _row(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "proposal_id": "p1",
        "codebase_key": KEYS.codebase_key,
        "worktree_key": KEYS.worktree_key,
        "finding_id": "f" * 32,
        "ecosystem": "npm",
        "package_name": "left-pad",
        "fix_version": "1.3.0",
        "advisory_ids_json": '["GHSA-1"]',
        "rule_ids_json": "[]",
        "source_run_id": "r1",
        "snapshot_digest": "d" * 64,
        "manifest_path": "package.json",
        "base_sha256": "b" * 64,
        "new_sha256": "n" * 64,
        "edits_json": '[{"section":"dependencies","start":1,"end":2,"from_spec":"1.0.0","to_spec":"1.3.0"}]',
        "diff_text": "--- a\n+++ b\n",
        "state": "prepared",
        "created_at_ms": 5,
        "updated_at_ms": 5,
        "applied_at_ms": None,
        "verified_at_ms": None,
        "verification_run_id": None,
    }
    row.update(overrides)
    return row


def test_the_worktree_root_comes_from_the_native_store() -> None:
    store = _Store([{"root": "/work/a", "paused": 1}, None])
    assert fixes._worktree(store, KEYS) == (Path("/work/a"), True)
    with pytest.raises(fixes.FixProposalError) as refused:
        fixes._worktree(store, KEYS)
    assert refused.value.code == "worktree_not_found"
    assert store.calls[0] == (
        "workspace_assessment_worktree_root",
        {"codebase_key": KEYS.codebase_key, "worktree_key": KEYS.worktree_key},
    )


@pytest.mark.parametrize(
    "answer",
    [{"root": "/work/a"}, {"root": 3, "paused": 0}, {"root": "/work/a", "paused": True}, []],
)
def test_a_malformed_worktree_answer_is_refused(answer: object) -> None:
    with pytest.raises(RuntimeError, match="workspace_assessment_worktree_root"):
        fixes._worktree(_Store([answer]), KEYS)


def test_listing_pages_until_the_limit_and_decodes_each_row(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fixes, "verify_proposals", lambda *_args, **_kwargs: None)
    first = {"items": [_row(proposal_id="p2"), _row(proposal_id="p1")], "next": [5, "p1"]}
    second = {"items": [_row(proposal_id="p0", state="applied", diff_text=None)], "next": None}
    store = _Store([first, second])
    listed = fixes.list_proposals(store, KEYS, limit=3, now_ms=9)
    assert [item["proposal_id"] for item in listed] == ["p2", "p1", "p0"]
    assert listed[0]["advisory_ids"] == ["GHSA-1"]
    assert listed[0]["edits"] == [{"section": "dependencies", "from_spec": "1.0.0", "to_spec": "1.3.0"}]
    assert listed[2]["diff"] is None
    assert store.calls[0][1]["limit"] == 3
    assert "before" not in store.calls[0][1]
    assert store.calls[1][1]["before"] == [5, "p1"]


@pytest.mark.parametrize(
    "answer",
    [
        None,
        {"items": []},
        {"items": [], "next": [1, "p"]},
        {"items": [{"proposal_id": "p1"}], "next": None},
        {"items": "x", "next": None},
    ],
)
def test_a_malformed_listing_is_refused(monkeypatch: pytest.MonkeyPatch, answer: object) -> None:
    monkeypatch.setattr(fixes, "verify_proposals", lambda *_args, **_kwargs: None)
    with pytest.raises(RuntimeError, match="list_workspace_fix_proposals"):
        fixes.list_proposals(_Store([answer]), KEYS, now_ms=1)


def test_fetch_reads_one_row_or_none() -> None:
    store = _Store([_row(), None, {"proposal_id": "p1"}])
    row = fixes._fetch(store, "p1")
    assert row is not None and row["proposal_id"] == "p1"
    assert fixes._fetch(store, "p9") is None
    with pytest.raises(RuntimeError, match="get_workspace_fix_proposal"):
        fixes._fetch(store, "p1")


def test_setting_state_sends_the_apply_flag() -> None:
    store = _Store([None, False])
    fixes._set_state(store, "p1", "applied", now_ms=7, applied=True)
    assert store.calls[0] == (
        "set_workspace_fix_proposal_state",
        {"proposal_id": "p1", "state": "applied", "now_ms": 7, "applied": True},
    )
    with pytest.raises(RuntimeError, match="set_workspace_fix_proposal_state"):
        fixes._set_state(store, "p1", "stale", now_ms=7)


def test_preparing_sends_each_planned_edit_with_a_fresh_id() -> None:
    planned: list[dict[str, object]] = [
        {
            "manifest_path": "package.json",
            "base_sha256": "b" * 64,
            "new_sha256": "n" * 64,
            "edits": [{"section": "dependencies", "start": 1, "end": 2, "from_spec": "1.0.0", "to_spec": "1.3.0"}],
            "diff": "diff",
        }
    ]
    identity: dict[str, object] = {
        "ecosystem": "npm",
        "package_name": "left-pad",
        "fix_version": "1.3.0",
        "advisory_ids": ["GHSA-1"],
        "rule_ids": [],
    }
    run: dict[str, object] = {"run_id": "r1", "snapshot_digest": "d" * 64}
    store = _Store([["kept"], _row(proposal_id="kept")])
    stored = fixes._store_prepared(store, KEYS, "f" * 32, run, planned, identity, now_ms=11)
    assert [item["proposal_id"] for item in stored] == ["kept"]
    method, args = store.calls[0]
    assert method == "store_prepared_workspace_fix_proposals"
    assert args["advisory_ids_json"] == '["GHSA-1"]'
    assert args["source_run_id"] == "r1"
    items = args["items"]
    assert isinstance(items, list) and len(items) == 1
    item = items[0]
    assert isinstance(item, dict)
    assert len(str(item["proposal_id"])) == 32
    assert base64.b64decode(str(item["edits_base64"])).decode() == (
        '[{"section":"dependencies","start":1,"end":2,"from_spec":"1.0.0","to_spec":"1.3.0"}]'
    )
    assert base64.b64decode(str(item["diff_base64"])).decode() == "diff"
    with pytest.raises(RuntimeError, match="store_prepared_workspace_fix_proposals"):
        fixes._store_prepared(_Store([[]]), KEYS, "f" * 32, run, planned, identity, now_ms=11)
    broken = [{**planned[0], "edits": "x"}]
    with pytest.raises(fixes.FixProposalError):
        fixes._store_prepared(_Store([]), KEYS, "f" * 32, run, broken, identity, now_ms=11)


def test_preparing_refuses_diffs_too_large_for_one_request() -> None:
    # Twenty diffs at the size limit, each all DEL characters: canonical JSON
    # would escape them six bytes wide, base64 keeps them at four thirds.
    diff = "\x7f" * fixes.MAX_FIX_DIFF_BYTES
    planned: list[dict[str, object]] = [
        {
            "manifest_path": f"p{index}/package.json",
            "base_sha256": "b" * 64,
            "new_sha256": "n" * 64,
            "edits": [],
            "diff": diff,
        }
        for index in range(fixes.MAX_PROPOSALS_PER_PREPARE)
    ]
    identity: dict[str, object] = {
        "ecosystem": "npm",
        "package_name": "left-pad",
        "fix_version": "1.3.0",
        "advisory_ids": [],
        "rule_ids": [],
    }
    run: dict[str, object] = {"run_id": "r1", "snapshot_digest": "d" * 64}
    ids = [f"id{index}" for index in range(len(planned))]
    store = _Store([ids, *[None] * len(planned)])
    assert fixes._store_prepared(store, KEYS, "f" * 32, run, planned, identity, now_ms=11) == []
    sent = store.calls[0][1]["items"]
    assert isinstance(sent, list)
    assert sum(len(str(item["diff_base64"])) for item in sent) < 3 * 1024 * 1024
    oversized = [*planned, *planned, *planned]
    with pytest.raises(fixes.FixProposalError):
        fixes._store_prepared(_Store([]), KEYS, "f" * 32, run, oversized, identity, now_ms=11)


def test_verdicts_are_settled_by_the_native_store(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_runner_authority as runner_authority

    run = {"run_id": "r2", "snapshot_digest": "e" * 64, "started_at_ms": 1, "coverage": {}, "findings": []}
    monkeypatch.setattr(assessments, "latest_assessed_run", lambda *_args: run)
    seen: list[dict[str, object]] = []

    def verdict(_name: str, payload: dict[str, object]) -> dict[str, object]:
        seen.append(payload)
        return {"updates": [{"proposal_id": "p1", "state": "verified_fixed"}, {"proposal_id": "zz", "state": "x"}]}

    monkeypatch.setattr(runner_authority, "native_runner_authority", verdict)
    pending = {
        "proposal_id": "p1",
        "ecosystem": "npm",
        "package_name": "left-pad",
        "fix_version": "1.3.0",
        "advisory_ids": '["GHSA-1"]',
        "rule_ids": "[]",
        "snapshot_digest": "d" * 64,
        "applied_at_ms": 4,
        "state": "applied",
        "verification_run_id": None,
    }
    store = _Store([{"items": [pending], "next": None}, False, {"items": [pending], "next": None}, True])
    assert fixes._settle_against_newest(store, KEYS, now_ms=30) is False
    assert fixes._settle_against_newest(store, KEYS, now_ms=30) is True
    proposals = seen[0]["proposals"]
    assert isinstance(proposals, list) and proposals[0]["advisory_ids"] == ["GHSA-1"]
    method, args = store.calls[1]
    assert method == "settle_workspace_fix_proposals"
    assert args["run_id"] == "r2"
    assert args["updates"] == [
        {
            "proposal_id": "p1",
            "state": "verified_fixed",
            "prior_state": "applied",
            "prior_verification_run_id": None,
        }
    ]


@pytest.mark.parametrize("answer", [True, False, "workspace_fix_verification_unsupported", None, 1, 0, "other"])
def test_single_transaction_verification_dispatch(monkeypatch: pytest.MonkeyPatch, answer: object) -> None:
    monkeypatch.setattr(fixes, "_native_verification_available", lambda: True)
    legacy: list[str] = []

    def old(*_args: object, **_kwargs: object) -> bool:
        legacy.append("old")
        return True

    monkeypatch.setattr(fixes, "_settle_against_newest", old)
    store = _Store([True, answer])
    if isinstance(answer, bool) or answer == "workspace_fix_verification_unsupported":
        fixes.verify_proposals(store, KEYS, now_ms=40)
    else:
        with pytest.raises(RuntimeError, match="verify_workspace_fix_proposals"):
            fixes.verify_proposals(store, KEYS, now_ms=40)
    assert store.calls == [
        ("workspace_fix_verification_pending", {"codebase_key": KEYS.codebase_key, "worktree_key": KEYS.worktree_key}),
        (
            "verify_workspace_fix_proposals",
            {"codebase_key": KEYS.codebase_key, "worktree_key": KEYS.worktree_key, "now_ms": 40},
        ),
    ]
    assert legacy == (["old"] if answer == "workspace_fix_verification_unsupported" else [])


def test_older_verifier_remains_available_before_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fixes, "_native_verification_available", lambda: False)
    legacy: list[str] = []

    def old(*_args: object, **_kwargs: object) -> bool:
        legacy.append("old")
        return True

    monkeypatch.setattr(fixes, "_settle_against_newest", old)
    store = _Store([])
    fixes.verify_proposals(store, KEYS, now_ms=40)
    assert store.calls == []
    assert legacy == ["old"]


def test_lost_verification_reply_never_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fixes, "_native_verification_available", lambda: True)

    def denied(*_args: object, **_kwargs: object) -> bool:
        raise AssertionError("uncertain native mutation must not retry")

    class _LostStore:
        def _native_store_call(self, method: str, *_args: object, **_kwargs: object) -> object:
            if method == "workspace_fix_verification_pending":
                return True
            raise TimeoutError("reply lost")

    monkeypatch.setattr(fixes, "_settle_against_newest", denied)
    with pytest.raises(TimeoutError, match="reply lost"):
        fixes.verify_proposals(_LostStore(), KEYS, now_ms=40)


@pytest.mark.parametrize("pending", [False, "workspace_fix_verification_unsupported", None, 0, "other"])
def test_native_preflight_no_work_or_exact_unsupported_is_not_a_writer(
    monkeypatch: pytest.MonkeyPatch,
    pending: object,
) -> None:
    monkeypatch.setattr(fixes, "_native_verification_available", lambda: True)
    legacy: list[str] = []

    def old(*_args: object, **_kwargs: object) -> bool:
        legacy.append("old")
        return True

    monkeypatch.setattr(fixes, "_settle_against_newest", old)
    store = _Store([pending, None] if pending is False else [pending])
    if pending is False or pending == "workspace_fix_verification_unsupported":
        fixes.verify_proposals(store, KEYS, now_ms=40)
    else:
        with pytest.raises(RuntimeError, match="workspace_fix_verification_pending"):
            fixes.verify_proposals(store, KEYS, now_ms=40)
    args = {"codebase_key": KEYS.codebase_key, "worktree_key": KEYS.worktree_key}
    expected = [("workspace_fix_verification_pending", args)]
    if pending is False:
        expected.append(("latest_workspace_assessment_run", args))
    assert store.calls == expected
    assert legacy == (["old"] if pending == "workspace_fix_verification_unsupported" else [])


def test_no_pending_proposals_still_refuses_a_malformed_latest_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fixes, "_native_verification_available", lambda: True)
    malformed = {
        "run_id": "r",
        "codebase_key": KEYS.codebase_key,
        "worktree_key": KEYS.worktree_key,
        "snapshot_digest": "d",
        "kind": "verification",
        "trigger_kind": "fix_verification",
        "state": "completed",
        "dirty_generation": 0.5,
        "coverage_json": "{}",
        "error_code": None,
        "created_at_ms": 10,
        "started_at_ms": 10,
        "finished_at_ms": 20,
        "findings_json": "[]",
    }
    store = _Store([False, malformed])
    with pytest.raises(RuntimeError, match="latest_workspace_assessment_run"):
        fixes.verify_proposals(store, KEYS, now_ms=40)
    assert [method for method, _args in store.calls] == [
        "workspace_fix_verification_pending",
        "latest_workspace_assessment_run",
    ]


def test_bound_foreign_write_refusal_keeps_historical_runner_limit_behavior(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_runner_authority as runner

    monkeypatch.setattr(fixes, "_native_verification_available", lambda: True)
    run = {"run_id": "r2", "snapshot_digest": "e" * 64, "started_at_ms": 1, "coverage": {}, "findings": []}
    monkeypatch.setattr(assessments, "latest_assessed_run", lambda *_args: run)

    def exceeds_limit(*_args: object, **_kwargs: object) -> dict[str, object]:
        raise runner.NativeRunnerAuthorityError("native_runner_authority_request_too_large")

    monkeypatch.setattr(runner, "native_runner_authority", exceeds_limit)
    pending = {
        "proposal_id": "p1",
        "ecosystem": "npm",
        "package_name": "left-pad",
        "fix_version": "1.3.0",
        "advisory_ids": '["GHSA-1"]',
        "rule_ids": "[]",
        "snapshot_digest": "d" * 64,
        "applied_at_ms": 4,
        "state": "applied",
        "verification_run_id": None,
    }
    # A positive probe, then an exact authenticated foreign unknown-method
    # marker permits the older runner; its size refusal must not settle.
    listed_row = _row(state="applied", diff_text=None, applied_at_ms=4)
    store = _Store(
        [
            True,
            "workspace_fix_verification_unsupported",
            {"items": [pending], "next": None},
            {"items": [listed_row], "next": None},
        ]
    )
    listed = fixes.list_proposals(store, KEYS, now_ms=40)
    assert len(listed) == 1 and listed[0]["proposal_id"] == "p1" and listed[0]["state"] == "applied"
    assert [method for method, _args in store.calls] == [
        "workspace_fix_verification_pending",
        "verify_workspace_fix_proposals",
        "list_workspace_fix_proposals_to_verify",
        "list_workspace_fix_proposals",
    ]


def test_native_budget_refusal_only_reads_the_proposal_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fixes, "_native_verification_available", lambda: True)
    row = _row(state="applied", diff_text=None, applied_at_ms=4)
    store = _Store([True, False, {"items": [row], "next": None}])
    [listed] = fixes.list_proposals(store, KEYS, now_ms=40)
    assert listed["state"] == "applied"
    assert listed["verification_run_id"] is None and listed["verified_at_ms"] is None
    assert [method for method, _args in store.calls] == [
        "workspace_fix_verification_pending",
        "verify_workspace_fix_proposals",
        "list_workspace_fix_proposals",
    ]


@pytest.mark.parametrize("committed", [False, True])
@pytest.mark.parametrize("framed", [False, True])
def test_uncertain_verification_reply_lists_only_authoritative_rows(
    monkeypatch: pytest.MonkeyPatch, committed: bool, framed: bool
) -> None:
    monkeypatch.setattr(fixes, "_native_verification_available", lambda: True)

    def denied(*_args: object, **_kwargs: object) -> bool:
        raise AssertionError("uncertain native mutation must not retry")

    monkeypatch.setattr(fixes, "_settle_against_newest", denied)
    state = "verified_fixed" if committed else "applied"
    run_id = "r2" if committed else None
    row = _row(state=state, verification_run_id=run_id, verified_at_ms=40 if committed else None)
    error = _unavailable("native_guard_store_unavailable")
    error.missing_transport_frame = not framed
    error.uncertain_frame = framed
    store = _Store([True, error, {"items": [row], "next": None}])
    listed = fixes.list_proposals(store, KEYS, now_ms=40)
    assert [(item["state"], item["verification_run_id"]) for item in listed] == [(state, run_id)]
    assert [method for method, _args in store.calls] == [
        "workspace_fix_verification_pending",
        "verify_workspace_fix_proposals",
        "list_workspace_fix_proposals",
    ]
    direct = _Store([True, error])
    with pytest.raises(NativeGuardStoreUnavailable) as refusal:
        fixes.verify_proposals(direct, KEYS, now_ms=40)
    assert refusal.value is error
    assert len(direct.calls) == 2


@pytest.mark.parametrize(
    "error",
    [
        _unavailable("native_guard_store_unavailable"),
        _unavailable("native_guard_store_response_invalid"),
        _unavailable("native_guard_store_args_invalid"),
        sqlite3.OperationalError("database is locked"),
        sqlite3.DatabaseError("database disk image is malformed"),
        TimeoutError("deadline"),
    ],
)
def test_listing_preserves_specific_verification_errors(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    monkeypatch.setattr(fixes, "_native_verification_available", lambda: True)
    store = _Store([True, error])
    with pytest.raises(type(error)) as refusal:
        fixes.list_proposals(store, KEYS, now_ms=40)
    assert refusal.value is error
    assert len(store.calls) == 2


def test_missing_preflight_or_listing_answer_is_not_a_success(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fixes, "_native_verification_available", lambda: True)
    error = _unavailable("native_guard_store_unavailable")
    error.missing_transport_frame = True
    for answers, calls in [([error], 1), ([True, error, error], 3)]:
        store = _Store(answers)
        with pytest.raises(NativeGuardStoreUnavailable) as refusal:
            fixes.list_proposals(store, KEYS, now_ms=40)
        assert refusal.value is error
        assert len(store.calls) == calls
