"""A sandboxed command waits for the daemon's lane before publishing its own."""

from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from codex_plugin_scanner.guard.cli import commands_dispatch_contained as sink
from codex_plugin_scanner.guard.cli import commands_hook_native_authority as authority
from codex_plugin_scanner.guard.runtime import restricted_pytest
from codex_plugin_scanner.guard.runtime.restricted_workspace_grant_lookup import grant_store

ANSWER: dict[str, object] = {"harness_response": {"decision": "allow"}}
WORKER = {"decision": "block", "reason_code": "worker"}


def _defer(reason: str) -> dict[str, object]:
    return {"outcome": "defer", "reason": reason}


class _Lane:
    """The lane's answers in turn, on a clock only the asks and pauses move."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *answers: dict[str, object] | None, uncertain: bool = False):
        self.now = 0.0
        self.answers = list(answers)
        self.uncertain = uncertain
        self.budgets: list[float] = []
        self.worker_budgets: list[float] = []

        def direct(*, deadline: float, on_uncertain: Any, **_kwargs: object) -> dict[str, object] | None:
            self.budgets.append(deadline - self.now)
            self.now += 0.05
            if self.uncertain:
                on_uncertain()
            return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]

        def review(*, deadline: float, **_kwargs: object) -> dict[str, object]:
            self.worker_budgets.append(deadline - self.now)
            return WORKER

        def sleep(seconds: float) -> None:
            self.now += seconds

        monkeypatch.setattr(authority, "time", SimpleNamespace(monotonic=lambda: self.now, sleep=sleep))
        monkeypatch.setattr(authority, "native_hook_direct", direct)
        monkeypatch.setattr(authority, "completed_harness_response", lambda rendered, *_args: rendered)
        monkeypatch.setattr(authority, "ResidentEvidenceClient", lambda **_kwargs: None)
        monkeypatch.setattr(authority, "HookWorker", lambda **_kwargs: SimpleNamespace(review_http_payload=review))

    def ask(self, tmp_path: Path, wait: float | None) -> dict[str, object]:
        options: dict[str, Any] = {} if wait is None else {"lane_wait_seconds": wait}
        return authority.try_native_hook_authority(
            payload={},
            harness="claude-code",
            home_dir=tmp_path,
            guard_home=tmp_path,
            workspace=tmp_path,
            store=cast(Any, SimpleNamespace()),
            deadline=8.0,
            event_name="PreToolUse",
            **options,
        )


def test_a_lane_that_reopens_answers_without_a_worker(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    lane = _Lane(monkeypatch, _defer("direct_lane_ack_missing"), _defer("direct_lane_unbound"), ANSWER)
    assert lane.ask(tmp_path, 6.0) == ANSWER["harness_response"]
    assert len(lane.budgets) == 3
    assert lane.worker_budgets == []


def test_a_lane_whose_binding_was_withdrawn_is_asked_again(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    lane = _Lane(monkeypatch, _defer("direct_hook_binding_incomplete"), ANSWER)
    assert lane.ask(tmp_path, 6.0) == ANSWER["harness_response"]
    assert lane.worker_budgets == []


def test_a_lane_that_stays_shut_leaves_the_worker_its_whole_budget(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    lane = _Lane(monkeypatch, _defer("direct_lane_ack_missing"))
    assert lane.ask(tmp_path, 6.0) == WORKER
    assert 6.0 <= lane.now < 6.5
    assert lane.worker_budgets == [pytest.approx(7.95)]


@pytest.mark.parametrize("reason", ["direct_approval_required", "direct_lane_workspace_unknown", None])
def test_any_other_deferral_goes_to_the_worker_at_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, reason: str | None
) -> None:
    lane = _Lane(monkeypatch, None if reason is None else _defer(reason))
    assert lane.ask(tmp_path, 6.0) == WORKER
    assert len(lane.budgets) == 1


def test_a_request_that_may_have_been_stored_is_not_sent_again(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    lane = _Lane(monkeypatch, _defer("direct_lane_ack_missing"), uncertain=True)
    assert lane.ask(tmp_path, 6.0) == WORKER
    assert len(lane.budgets) == 1


def test_an_ordinary_hook_does_not_wait(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    lane = _Lane(monkeypatch, _defer("direct_lane_ack_missing"))
    assert lane.ask(tmp_path, None) == WORKER
    assert len(lane.budgets) == 1


def test_only_windows_with_a_daemon_waits(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def wait(name: str) -> float:
        monkeypatch.setattr(sink, "os", SimpleNamespace(name=name))
        return sink._lane_wait_seconds(tmp_path)

    assert wait("nt") == 0.0
    (tmp_path / "daemon-state.json").write_text("{}", encoding="utf-8")
    assert wait("nt") == 6.0
    assert wait("posix") == 0.0


def test_the_git_check_of_a_test_run_is_kept_in_the_active_guard_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "other").mkdir()
    seen: list[Path] = []

    def watched(*_args: object, guard_home: Path, **_kwargs: object):
        seen.append(guard_home)
        return nullcontext({})

    monkeypatch.setattr(restricted_pytest, "watched_git_data", watched)
    plan = cast(Any, SimpleNamespace(workspace=tmp_path))
    with (
        grant_store(cast(Any, SimpleNamespace(guard_home=tmp_path / "other"))),
        restricted_pytest._git_data_checked(plan, read_only_workspace=False),
    ):
        pass
    assert seen == [(tmp_path / "other").resolve()]
