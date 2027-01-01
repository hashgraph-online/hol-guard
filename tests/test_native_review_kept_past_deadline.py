"""A retry past its hook deadline keeps an Allow once for the next retry.

When the hook deadline has already passed, the approve-once retry only peeks,
so the approval is not spent on an answer the harness no longer reads. A
retry still in time spends it, but tells the store the time by which it must
answer, so a store call that outlasts the deadline does not spend it either.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import TypedDict

import pytest

from codex_plugin_scanner.guard.hook_review import hook_native_review_approval, hook_native_review_pause_selection
from codex_plugin_scanner.guard.native_hook_review_pause import PauseSelection
from codex_plugin_scanner.guard.store import GuardStore
from tests.hook_transport_support import bind_scalar
from tests.native_review_evidence_support import resident_review_evidence
from tests.test_native_review_exact_action_always import _HARNESS, _verdict, _wrangler_workspace

# Far enough ahead that every step before the settle runs in time.
_DEADLINE = time.monotonic() + 1_000_000.0


def _pause(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    deadline: float = _DEADLINE,
    preview: Callable[..., PauseSelection] | None = None,
    claimed_reply: str = "pending",
    claim_saved_approval: bool = True,
    claimed_saved_allow_hash: str | None = None,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    workspace = _wrangler_workspace(tmp_path, monkeypatch)
    store = GuardStore(tmp_path / "guard-home")
    calls: list[dict[str, object]] = []

    def _settle(*_args: object, **kwargs: object) -> str | None:
        calls.append(kwargs)
        cutoff = kwargs.get("spend_before_ms")
        late = isinstance(cutoff, int) and cutoff <= 0
        return "pending" if kwargs.get("peek") or late else None

    def claimed_selection(method: str, **kwargs: object) -> dict[str, object]:
        assert method == "select_claimed_native_review"
        calls.append(kwargs)
        return {"action": "reuse", "reuse": claimed_reply, "without_reuse": "queue"}

    monkeypatch.setattr(store, "submit_claimed_review", claimed_selection)
    bind_scalar(monkeypatch, _settle)
    from codex_plugin_scanner.guard import native_stdio

    exchange = native_stdio.driver_exchange

    def transport(plan, limit, request, respond, **options):
        def reply(step) -> dict[str, object] | None:
            if step["op"] == "effect" and step["attach"] not in {"complete", "scalar"}:
                if preview is None:
                    return {"ok": True, "missing": True}
                observed = preview()
                return {
                    "ok": True,
                    "value": {
                        "action": observed.disposition,
                        "reuse": observed.reuse,
                        "response": observed.response,
                    },
                }
            return respond(step)

        return exchange(plan, limit, request, reply if "selection" in request else respond, **options)

    monkeypatch.setattr(native_stdio, "driver_exchange", transport)
    result, receipt = _verdict()

    class Review(TypedDict):
        harness: str
        payload: dict[str, object]
        native_result: dict[str, object]
        native_receipt: dict[str, object] | None
        workspace: Path
        guard_home: Path
        home_dir: Path

    review: Review = {
        "harness": _HARNESS,
        "payload": {"tool_name": "Bash", "tool_input": {"command": "cat package.json"}, "cwd": str(workspace)},
        "native_result": result,
        "native_receipt": receipt,
        "workspace": workspace,
        "guard_home": tmp_path / "guard-home",
        "home_dir": workspace.parent / "home",
    }
    response = hook_native_review_approval.pause_native_pre_tool_for_approval(
        store,
        **review,
        review_evidence=resident_review_evidence(**review),
        deadline=deadline,
        claim_saved_approval=claim_saved_approval,
        claimed_saved_allow_hash=claimed_saved_allow_hash,
    )
    return response, calls


def test_a_retry_past_its_deadline_keeps_the_once_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    # Only the settle step sees the hook deadline as passed; the steps before
    # it run as they would on a slow host that has just run out of time.
    monkeypatch.setattr(
        hook_native_review_pause_selection, "time", SimpleNamespace(monotonic=lambda: _DEADLINE + 1.0, time=lambda: 0.0)
    )
    response, calls = _pause(tmp_path, monkeypatch)
    assert [(call["spend"], call["peek"], call["spend_before_ms"]) for call in calls] == [(False, True, None)]
    assert "native_review_approval_kept_for_retry" in json.dumps(response)


def test_a_retry_in_time_spends_with_its_answer_by_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    monkeypatch.setattr(
        hook_native_review_pause_selection,
        "time",
        SimpleNamespace(monotonic=lambda: _DEADLINE - 2.5, time=lambda: 1000.0),
    )
    _response, calls = _pause(tmp_path, monkeypatch)
    assert [(call["spend"], call["peek"], call["spend_before_ms"]) for call in calls] == [
        (False, True, None),
        (True, False, 1_002_500),
    ]


def test_a_claimed_retry_past_its_deadline_sends_the_passed_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    # The resident's claimed settle makes the check itself, so the claimed
    # retry spends with an answer-by time that has already passed.
    monkeypatch.setattr(
        hook_native_review_pause_selection, "time", SimpleNamespace(monotonic=lambda: _DEADLINE + 1.0, time=lambda: 0.5)
    )
    response, calls = _pause(tmp_path, monkeypatch, claimed_saved_allow_hash="once-hash")
    assert [(call["claim_saved_approval"], call["spend_before_ms"]) for call in calls] == [(True, -500)]
    assert "native_review_approval_kept_for_retry" in json.dumps(response)


def test_a_claimed_retry_with_an_expired_deadline_keeps_the_once_before_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path
) -> None:
    deadline = _DEADLINE
    monkeypatch.setattr(
        hook_native_review_pause_selection,
        "time",
        SimpleNamespace(monotonic=lambda: _DEADLINE + 1.0, time=lambda: 0.5),
    )
    response, calls = _pause(
        tmp_path,
        monkeypatch,
        deadline=deadline,
        claimed_saved_allow_hash="once-hash",
    )
    assert "native_review_approval_kept_for_retry" in json.dumps(response)
    assert [call["claimed_saved_allow_hash"] for call in calls] == ["once-hash"]
    assert calls[0]["pause_plan"] is not None


@pytest.mark.parametrize("reuse", ["allowed", "blocked"])
def test_late_claimed_live_selection_times_out_before_rendering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path, reuse: str
) -> None:
    monkeypatch.setattr(hook_native_review_pause_selection, "time", SimpleNamespace(monotonic=lambda: _DEADLINE + 1.0))
    with pytest.raises(TimeoutError, match="Native approval review deadline expired"):
        _pause(
            tmp_path, monkeypatch, claimed_saved_allow_hash="once-hash", claim_saved_approval=False, claimed_reply=reuse
        )


@pytest.mark.parametrize("disposition", ["queue", "reuse"])
def test_a_late_selection_reply_preserves_a_pending_retry_without_queuing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_context_digest: Path, disposition: str
) -> None:
    clock = SimpleNamespace(monotonic=lambda: _DEADLINE - 1.0, time=lambda: 1000.0)
    monkeypatch.setattr(hook_native_review_pause_selection, "time", clock)

    def preview(*_args: object, **_kwargs: object) -> PauseSelection:
        clock.monotonic = lambda: _DEADLINE + 1.0
        return PauseSelection(disposition, "pending" if disposition == "reuse" else None)

    if disposition == "queue":
        with pytest.raises(TimeoutError):
            _pause(tmp_path, monkeypatch, preview=preview)
    else:
        response, calls = _pause(tmp_path, monkeypatch, preview=preview)
        assert not calls
        assert "native_review_approval_kept_for_retry" in json.dumps(response)
