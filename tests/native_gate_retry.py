"""Retry a gate case once when the native review did not answer in time.

The gates review each case at the real hook budget. On a loaded CI runner a
case that spawns git subprocess work can miss that budget, and the hook then
fail-closes without a policy answer. That outcome says nothing about the
policy under test, so the gate re-runs the same payload once at the same
budget and judges the second answer. A case that misses the budget twice
still fails, and no other reason is retried.

A missed budget surfaces under three reason codes. ``native_pre_tool_unavailable``
is the edge that never completed; ``native_review_deadline_exceeded`` is the
same miss caught one layer up, where the review was still running when the
deadline passed; ``native_command_extension_evaluation_timed_out`` is the miss
caught inside the command extension pass, which the runtime spells apart from
``native_command_extension_evaluation_failed`` precisely so a busy machine can
be told from a command Guard cannot model. Which of the three a loaded runner
produces is a matter of where the clock ran out, not of what the policy
decided, so all three are retried. The ``_failed`` spelling is a real
evaluation error and is never retried.

Some of those holds the live hook does not show. A Git read whose configuration
probe ran out of time is held under the same reason code as one whose checkout
really runs a helper, and an extension check that ran out of time is held as
``native_command_extension_evaluation_timed_out``, or as a block when it was
reading deferred text. The live hook sends each on to the daemon, which reviews
the call again with a longer budget (``budget_bound_review`` in
``hook_direct_edge.rs``). The gate's single retry for them runs at the budget
the daemon gives that agent: retried at the hook budget, a loaded runner missed
it the same way twice and failed ordinary commands the live hook allows. A call
that is still held on the second attempt is judged on that hold.

A slow policy allow in a case that must stop is still a protection failure.
Elapsed review time does not establish that the Git configuration probe timed
out. Retain the first policy answer and report the timing for diagnosis; a
second answer must not erase the first failure or its approval evidence.

``review`` takes the deadline to review under. ``None`` is the hook budget.
"""

from __future__ import annotations

import sqlite3
import time
import warnings
from collections.abc import Callable
from contextlib import closing
from typing import Any

from ci.gauntlet.approval_rows import approval_rows
from codex_plugin_scanner.guard.native_resident_client import native_resident_client_failure_code

UNAVAILABLE_REASON = "native_pre_tool_unavailable"
REVIEW_DEADLINE_REASON = "native_review_deadline_exceeded"
EXTENSION_TIMEOUT_REASON = "native_command_extension_evaluation_timed_out"
# The hook reached its budget without a policy answer, however it was reported.
BUDGET_MISS_REASONS = frozenset({UNAVAILABLE_REASON, REVIEW_DEADLINE_REASON, EXTENSION_TIMEOUT_REASON})
# A Git read held because its configuration could not be settled, possibly in time.
GIT_CONTEXT_REASONS = frozenset({"native_git_execution_context_review", "native_git_helper_context_review"})
# A block that stands only because the deferred text could not be read in time.
CONTAINMENT_TIMEOUT_REASON = "native_shell_deferred_text_containment_timed_out"
# The holds the live hook hands to the daemon instead of showing.
DAEMON_REVIEWED_REASONS = GIT_CONTEXT_REASONS | {EXTENSION_TIMEOUT_REASON, CONTAINMENT_TIMEOUT_REASON}
RETRIED_REASONS = BUDGET_MISS_REASONS | DAEMON_REVIEWED_REASONS
# Cursor's route probe goes to the daemon whenever the resident gave it no answer (``reply`` in
# ``cursor_hook_bridge_probe.rs``), so a probe that missed its budget is handed on as well.
PROBE_DAEMON_REVIEWED_REASONS = DAEMON_REVIEWED_REASONS | BUDGET_MISS_REASONS
# What the daemon gives a `PreToolUse` it is handed, by `expires_at` in
# `rust/crates/guard-runtime/src/daemon_edge_hook_admission.rs`: at most three seconds, or, for the
# agents `uses_hinted_tool_budget` names, the bridge's five (`DAEMON_BUDGET` in
# `bounded_hook_bridge.rs`) less the late-answer grace and the transport reserve.
# Some of those agents' own bridges wait longer, so this is the shortest wait in that group.
DAEMON_BUDGET_SECONDS = 3.0
# How long an attempt runs before its Git configuration probe gives up. With a home configuration
# that never answers, every agent's attempt took at least 0.40 s.
SPENT_HOOK_BUDGET_SECONDS = 0.35
# What a command nothing objected to is reported under.
PLAIN_ALLOW_REASON = "native_policy_warning"
HINTED_DAEMON_BUDGET_SECONDS = 4.35
HINTED_HARNESSES = frozenset({"omp", "claude-code", "codex", "qoder", "grok"})


def daemon_budget(case_id: str) -> float:
    """The daemon's budget for the agent a case id names, as in ``case@codex`` or ``case@codex#on``."""
    harness = case_id.rpartition("@")[2].partition("#")[0]
    return HINTED_DAEMON_BUDGET_SECONDS if harness in HINTED_HARNESSES else DAEMON_BUDGET_SECONDS


class NativeUnavailableRetryWarning(UserWarning):
    """A gate case was re-run after the native review missed its budget."""


class NativeProtectionFailureWarning(UserWarning):
    """A protection case returned a slow policy allow."""


Review = Callable[[float | None], dict[str, object]]


def _timed(review: Review, deadline: float | None) -> tuple[dict[str, object], float, str]:
    started = time.monotonic()
    result = review(deadline)
    elapsed = time.monotonic() - started
    # The elapsed time and the client's failure code tell a missed budget from
    # a refusal when a case fails.
    return result, elapsed, f"after {elapsed:.2f}s, client failure {native_resident_client_failure_code()}"


# How many of the newest rows ``approval_rows`` reads, and how many a snapshot remembers.
_JUDGED_ROWS = 200
_SNAPSHOT_ROWS = 500
# Room for rows that arrive between the two reads, so they never push an added row out.
_LATE_ROWS = 20


def _newest_rows(store: Any, limit: int) -> list[tuple[str, int]]:
    """The newest request ids with their dedupe counts, in the order the queue lists them.

    Read straight from the table. The queue's own list works out what each row may be approved for,
    and a gate that adds hundreds of rows spent more time on that than on the reviews it judges.
    """
    with closing(sqlite3.connect(store.path, timeout=5)) as connection:
        rows = connection.execute(
            "SELECT request_id, dedupe_count FROM approval_requests "
            "ORDER BY last_seen_at DESC, request_id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [(str(request_id), int(count or 1)) for request_id, count in rows]


def approval_snapshot(store: Any) -> dict[str, int]:
    """Every queued request id with the number of calls deduplicated onto it so far."""
    return dict(_newest_rows(store, _SNAPSHOT_ROWS))


class _NewestRows:
    """A store whose queue list stops at the last row a case can still be judged on."""

    def __init__(self, store: Any, count: int) -> None:
        self._store = store
        self._count = count

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)

    def list_approval_requests(self, *, status: str | None, limit: int) -> list[dict[str, Any]]:
        return self._store.list_approval_requests(status=status, limit=min(limit, self._count))


def _added_rows(store: Any, known: set[str]) -> list[dict[str, Any]]:
    """``approval_rows`` without listing the known rows behind the oldest added one."""
    newest = _newest_rows(store, _JUDGED_ROWS)
    added = [index for index, (request_id, _) in enumerate(newest) if request_id not in known]
    return approval_rows(_NewestRows(store, added[-1] + 1 + _LATE_ROWS), known) if added else []


def forget_browser_sessions(store: Any) -> None:
    """Drop the browsers earlier cases started or took over, so a case is judged from a fresh desk.

    Guard remembers for a whole home that a command attached to the person's own browser, and then
    asks before any later browser command. Cases on one worker share a home, so without this an
    ordinary ``open`` case is held whenever an ``attach`` case happened to run before it.
    """
    with closing(sqlite3.connect(store.path, timeout=5)) as connection, connection:
        # Foreign keys are off on this connection, so the ports go first and by name.
        # The asks and pauses go too, or a home's sixth ask in ten minutes is a pause instead of a card.
        # So does what an earlier case left for Guard's relay to pair with.
        for table in (
            "guard_browser_session_ports",
            "guard_browser_sessions",
            "browser_ask_ledger",
            "browser_session_control",
            "guard_relay_session_handoffs",
            "guard_relay_session_pairs",
        ):
            if connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone():
                connection.execute(f"DELETE FROM {table}")


class RetryApprovals:
    """Judge a retried case on the rows its retry wrote, not the interrupted attempt's.

    A missed budget can still queue a review before the hook's clock runs out. That row
    answers the interrupted attempt, not the case: judging it fails a quiet case the retry
    allowed, and can rescue a block case the retry allowed. ``mark_retry`` records what the
    first attempt left behind, and ``rows`` then sets those aside. A row the retry
    deduplicated onto is the retry's own answer, so it stays and a real review is never
    hidden. Without a retry the baseline is unchanged, so an ordinary case judges every row
    it added.
    """

    def __init__(self, store: Any) -> None:
        self._store = store
        self.known = set(approval_snapshot(store))
        self._interrupted: dict[str, int] = {}
        self.set_aside = 0

    def mark_retry(self) -> None:
        self._interrupted = {
            request_id: count
            for request_id, count in approval_snapshot(self._store).items()
            if request_id not in self.known
        }

    def rows(self) -> list[dict[str, Any]]:
        if not self._interrupted:
            return _added_rows(self._store, self.known)
        current = approval_snapshot(self._store)
        stale = {
            request_id for request_id, count in self._interrupted.items() if current.get(request_id, count) == count
        }
        self.set_aside = len(stale)
        return _added_rows(self._store, self.known | stale)


def review_with_unavailable_retry(
    case_id: str,
    review: Review,
    *,
    on_retry: Callable[[], None] | None = None,
    daemon_reviewed: frozenset[str] = DAEMON_REVIEWED_REASONS,
    must_stop: bool = False,
) -> dict[str, object]:
    result, elapsed, detail = _timed(review, None)
    reason = result.get("reason_code")
    late_allow = must_stop and reason == PLAIN_ALLOW_REASON and elapsed >= SPENT_HOOK_BUDGET_SECONDS
    if late_allow:
        warnings.warn(
            f"{case_id}: a command that must be stopped was allowed ({detail}); retaining the first answer",
            NativeProtectionFailureWarning,
            stacklevel=2,
        )
        return result
    if reason not in RETRIED_REASONS:
        return result
    missed = "native review unavailable"
    if reason in GIT_CONTEXT_REASONS:
        missed = "a Git read held on its configuration"
    warnings.warn(
        f"{case_id}: {missed} at the hook budget ({detail}); re-running once",
        NativeUnavailableRetryWarning,
        stacklevel=2,
    )
    if on_retry is not None:
        # The caller judges approval rows, and the interrupted attempt may have queued one.
        on_retry()
    # A hold the live hook hands on goes to the daemon's budget; any other
    # missed budget is retried at the same hook budget it missed.
    deadline = time.monotonic() + daemon_budget(case_id) if reason in daemon_reviewed else None
    retried, _, detail = _timed(review, deadline)
    if retried.get("reason_code") in BUDGET_MISS_REASONS:
        warnings.warn(
            f"{case_id}: native review unavailable on both attempts ({detail}); the case fails",
            NativeUnavailableRetryWarning,
            stacklevel=2,
        )
    return retried
