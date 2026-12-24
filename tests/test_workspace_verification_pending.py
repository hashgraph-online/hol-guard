"""Repair a missing schema before dispatch, never after an uncertain write."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import workspace_fix_verification_pending as pending

_MISSING = "workspace_fix_verification_schema_missing"
_UNSUPPORTED = "workspace_fix_verification_unsupported"


@pytest.mark.parametrize(
    ("answers", "repair", "expected", "calls", "repairs"),
    [
        ([True], True, True, 1, 0),
        ([False], True, False, 1, 0),
        ([_UNSUPPORTED], True, _UNSUPPORTED, 1, 0),
        ([_MISSING], False, False, 1, 1),
        ([_MISSING, True], True, True, 2, 1),
        ([_MISSING, False], True, False, 2, 1),
        ([_MISSING, _MISSING], True, False, 2, 1),
        ([_MISSING, _UNSUPPORTED], True, False, 2, 1),
        ([_MISSING, None], True, None, 2, 1),
    ],
)
def test_pending_schema_repair_is_exact_pre_dispatch_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    answers: list[object],
    repair: bool,
    expected: object,
    calls: int,
    repairs: int,
) -> None:
    replies = iter(answers)
    seen = []
    repaired = []
    args = {"codebase_key": "codebase", "worktree_key": "worktree"}

    def call(method: str, supplied: dict[str, object]) -> object:
        assert method == "workspace_fix_verification_pending" and supplied == args
        seen.append(method)
        return next(replies)

    store = SimpleNamespace(_native_store_call=call, guard_home=tmp_path, path=tmp_path / "guard.db")

    def restore(*, guard_home: Path, store_path: Path) -> bool:
        assert guard_home == store.guard_home and store_path == store.path
        repaired.append(store_path)
        return repair

    monkeypatch.setattr(pending, "restore_missing_workspace_fix_verification_indexes", restore)
    assert pending.pending_verification(store, args) == expected
    assert len(seen) == calls and len(repaired) == repairs
