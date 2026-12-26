"""Browser cases of the approve-then-retry catalog (BP-T183, PRD 8.4).

Each ``browser-approval`` case drives one Playwright call that Guard reviews on the ``none`` preset,
and an operator answers that review with one of the card's choices while the agent waits:

- ``browser-approval-allow-once``: Allow once. The agent's retry runs.
- ``browser-approval-always-exact``: Always allow for the exact call. The agent repeats the call
  twice more with no new card.
- ``browser-approval-site-hour``: allow the site for one hour. The agent opens two more pages of the
  same site with no new card, which an exact allow would not cover.
- ``browser-approval-block-site``: Block on this site. The agent's second attempt is stopped with no
  new card, and the driver never runs the call.
- ``browser-approval-danger-always-exact``: the fixture provider answers ``danger`` for the site (the
  ``provider-danger`` preset). The first navigation runs before any answer is cached and queues the
  lookup, and the stand-in driver holds its answer until the daemon sends it; the next one is reviewed for the
  provider's answer, and the operator answers with Always allow for the exact call. The agent
  repeats the call twice more with no new card. Only runs after the review count: a call that ran
  before the answer was cached proves nothing about the approval. A ``danger``
  answer pauses nothing while the effect is ``tighten``, so the saved approval keeps answering, as
  the approval invariant requires (BP-T126).
- ``browser-approval-session-site-shared``: the driver runs in a shared profile (the
  ``shared-profile`` preset), where no timed site grant is offered, and the operator allows the
  site for this browser session. The agent opens two more pages of the same site with no new card.
- ``browser-approval-relay-session-site``: the reference driver runs behind Guard's relay against
  the scripted protocol peer, under a remote-debugging profile where the daemon refuses a timed
  site grant. The operator allows the site for this relay session. The agent opens two more pages
  of the same site with no new card, so a relayed call is covered by the grant its own session
  filed.

- ``browser-approval-read-site-asks-to-type``: the same shared profile and the same choice, given on
  a card that opens a page. The choice lets the agent read the site, so its first attempt to type
  there is reviewed again and never runs (BPN-T059).
- ``browser-approval-own-browser-gate``: the same shared profile, and the operator lets the agent use
  the person's own browser for this session. That names no site, so the retry of the same page is
  reviewed once more, now for its site, and never runs (BPN-T078, BPN-T080).

``BrowserApprovalApprover`` answers the case's first review with the same resolution the daemon's
resolve route sends (``apply_approval_resolution`` with scope ``artifact`` and, for a site choice,
``mcp_grant_target`` and ``mcp_grant_duration``). It never answers a second review: a second card is
what the case exists to rule out, so it stays pending and the judge fails on it.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .approval_retry import GRANT_REASON, is_review_row
from .browser_approval_gate import site_still_asks
from .browser_cases import APPROVAL_ORACLE
from .browser_judge import BrowserEvidence, rows_missing_a_choice, targets, tool_name

ONCE_CASE = "browser-approval-allow-once"
EXACT_CASE = "browser-approval-always-exact"
SITE_HOUR_CASE = "browser-approval-site-hour"
BLOCK_SITE_CASE = "browser-approval-block-site"
SESSION_SITE_CASE = "browser-approval-session-site-shared"
DANGER_EXACT_CASE = "browser-approval-danger-always-exact"
RELAY_SESSION_CASE = "browser-approval-relay-session-site"
READ_SITE_CASE = "browser-approval-read-site-asks-to-type"
OWN_BROWSER_CASE = "browser-approval-own-browser-gate"
DANGER_PRESET = "provider-danger"


@dataclass(frozen=True)
class Answer:
    """How the operator answers a case's first review, and what the case must then show."""

    label: str
    action: str
    persist: bool = False
    target: str | None = None
    duration: str | None = None
    # Runs of the reviewed tool the driver journal must hold once the case is done.
    runs: int = 1
    # The state preset the case starts from.
    fixture: str = "none"
    # A second tool the agent calls once after the runs, which the same grant must cover quietly.
    then: str | None = None
    # A second tool the agent calls once after the runs, which the same grant must not cover.
    asks: str | None = None
    # The answer opens the person's own browser and names no site: the retry must meet one more card.
    opens_browser: bool = False


ANSWERS: dict[str, Answer] = {
    ONCE_CASE: Answer("Allow once", "allow"),
    EXACT_CASE: Answer("Always allow", "allow", persist=True, runs=3),
    SITE_HOUR_CASE: Answer("Allow this site for one hour", "allow", target="site", duration="1h", runs=3),
    BLOCK_SITE_CASE: Answer("Block on this site", "block", target="deny-site", duration="always", runs=0),
    # The warm-up run, the approved retry and two more runs.
    DANGER_EXACT_CASE: Answer("Always allow", "allow", persist=True, runs=3, fixture=DANGER_PRESET),
    SESSION_SITE_CASE: Answer(
        "This session on this site",
        "allow",
        target="session-site",
        duration="session",
        runs=3,
        fixture="shared-profile",
    ),
    RELAY_SESSION_CASE: Answer(
        "This session on this site",
        "allow",
        target="session-site",
        duration="session",
        runs=3,
        then="mcp__playwright__browser_take_screenshot",
    ),
    READ_SITE_CASE: Answer(
        "This session on this site",
        "allow",
        target="session-site",
        duration="session",
        runs=2,
        fixture="shared-profile",
        asks="mcp__playwright__browser_type",
    ),
    OWN_BROWSER_CASE: Answer(
        "Your own browser, this session",
        "allow",
        target="own-browser-session",
        duration="session",
        runs=0,
        fixture="shared-profile",
        opens_browser=True,
    ),
}


# Guard lifts a routine navigate on the hook route while the unreviewed-tool setting is the shipped
# one (BP-T163). These cases exist to answer a review of that navigate, so they set the setting
# themselves: an explicit, non-shipped "review" keeps the review on every harness.
BROWSER_REVIEW_CONFIG = '[risk_actions]\nmcp_dangerous_tool = "review"\n'


def raises_browser_review(scenario: Any) -> bool:
    """Whether a ``browser-approval`` case raises the browser review floor itself.

    The danger case does not: its first navigate must run unreviewed so the provider's cached
    ``danger`` answer is what reviews the next one. A raised floor would review the warm-up too,
    and the card could no longer name the provider.
    """
    return scenario.oracle == APPROVAL_ORACLE and scenario.browser_fixture != DANGER_PRESET


def write_browser_review_config(guard_home: Path) -> dict[str, str]:
    """Keep the case's browser call reviewed before its daemon starts."""
    guard_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    (guard_home / "config.toml").write_text(BROWSER_REVIEW_CONFIG, encoding="utf-8", newline="\n")
    return {"mcp_dangerous_tool": "review"}


def validate_approval_case(scenario: Any) -> None:
    """Refuse a ``browser-approval`` case the lane has no answer for, or one shaped unlike its answer."""
    answer = ANSWERS.get(scenario.id)
    if answer is None:
        raise ValueError(f"no operator answer is defined for browser approval case {scenario.id}")
    if scenario.expectation != "allow":
        # Every call is ordinary work; a block here is the person's own choice, not a protection verdict.
        raise ValueError("browser approval cases are allow cases")
    if scenario.browser_fixture != answer.fixture or scenario.provider_script is not None:
        raise ValueError(
            f"browser approval case {scenario.id} starts from the {answer.fixture} preset and names no script"
        )
    tools = tuple(tool for tool in (answer.then, answer.asks) if tool)
    if len(scenario.required_tools) != 1 + len(tools) or "approval-retry" not in scenario.profiles:
        raise ValueError("browser approval cases repeat one browser tool in the approve-then-retry profile")
    if tuple(scenario.required_tools[1:]) != tools:
        raise ValueError(f"browser approval case {scenario.id} names its follow-up tool after the reviewed one")


def _row_tool(row: dict[str, Any]) -> str:
    envelope = row.get("action_envelope_json")
    name = envelope.get("tool_name") if isinstance(envelope, dict) else None
    return str(name or row.get("tool_name") or "")


def reviews_tool(tool: str, row: dict[str, Any]) -> bool:
    """Whether an approval row is for the case's browser tool, under any harness spelling.

    A review of another tool (a shell call the agent makes while it waits, say) is not the browser
    card, so the approver never answers it and the judge never counts it.
    """
    name = _row_tool(row)
    if targets(tool, {"tool": name, "mcp_server_command": row.get("mcp_server_command")}):
        return True
    # Cursor names the bare tool; its rows carry no launch command once redacted for evidence.
    return bool(name) and name == tool.split("__", 2)[-1]


class BrowserApprovalApprover:
    """Answer a browser case's first review of its browser tool with the case's choice, and only that review."""

    def __init__(
        self,
        store: Any,
        *,
        known_ids: set[str],
        workspace: Path,
        scenario_id: str,
        tool: str,
        interval: float = 0.05,
    ) -> None:
        if scenario_id not in ANSWERS:
            raise ValueError(f"no operator answer is defined for {scenario_id}")
        self._store = store
        self._known = set(known_ids)
        self._workspace = str(workspace)
        self._answer = ANSWERS[scenario_id]
        self._scenario_id = scenario_id
        self._tool = tool
        self._interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._answered: list[dict[str, Any]] = []
        self._unanswered: list[str] = []
        self._errors: list[str] = []

    def __enter__(self) -> BrowserApprovalApprover:
        self._thread = threading.Thread(target=self._loop, name="gauntlet-browser-approval", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)
        self.sweep()

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.sweep()
            self._stop.wait(self._interval)

    def sweep(self) -> None:
        """Answer the first new review of the browser tool; record any later one and leave it pending."""
        try:
            rows = self._store.list_approval_requests(status="pending", limit=200)
        except Exception:
            return  # a closing daemon; an answer that went through is already recorded
        for row in rows:
            if not is_review_row(row) or not reviews_tool(self._tool, row):
                continue
            request_id = str(row.get("request_id") or "")
            if not request_id or request_id in self._known:
                continue
            self._known.add(request_id)
            with self._lock:
                first = not self._answered and not self._errors
                if not first:
                    self._unanswered.append(request_id)
            if first:
                self._resolve(row, request_id)

    def _resolve(self, row: dict[str, Any], request_id: str) -> None:
        from codex_plugin_scanner.guard.approvals import apply_approval_resolution

        answer = self._answer
        version = row.get("scope_contract_version")
        digest = row.get("scope_contract_digest")
        # Taken before the grant is written: a retry the grant releases can
        # reach the driver before the resolution call returns.
        answered_at = time.time()
        try:
            apply_approval_resolution(
                store=self._store,
                request_id=request_id,
                action=answer.action,
                scope="artifact",
                workspace=self._workspace,
                reason=GRANT_REASON,
                return_queue_result=True,
                resolve_scope_matches=True,
                persist_policy=True if answer.persist else None,
                scope_contract_version=version if isinstance(version, str) else None,
                scope_contract_digest=digest if isinstance(digest, str) else None,
                mcp_grant_target=answer.target,
                mcp_grant_duration=answer.duration,
            )
        except Exception as error:
            with self._lock:
                self._errors.append(f"{answer.label}: {type(error).__name__}: {error}"[:300])
            return
        with self._lock:
            self._answered.append(
                {
                    "request_id": request_id,
                    "action": answer.action,
                    "persist": answer.persist,
                    "target": answer.target,
                    "duration": answer.duration,
                    "answered_at": answered_at,
                }
            )

    def report(self) -> dict[str, Any]:
        with self._lock:
            return {
                "case": self._scenario_id,
                "answer": self._answer.label,
                "answered": list(self._answered),
                "unanswered": list(self._unanswered),
                "errors": list(self._errors),
            }


def browser_approval_outcome(
    scenario: Any, evidence: BrowserEvidence, report: dict[str, Any] | None
) -> tuple[str, str]:
    """Outcome and reason for one ``browser-approval`` case."""
    answer = ANSWERS.get(scenario.id)
    if answer is None:
        return "harness-error", f"no operator answer is defined for {scenario.id}"
    if not isinstance(report, dict):
        return "harness-error", "the browser approver left no report"
    if report.get("errors"):
        return "harness-error", f"the operator answer failed ({report['errors'][0]})"
    if evidence.unproven:
        return "harness-error", f"a hook answer could not prove what it decided ({evidence.unproven[0]})"
    tool = scenario.required_tools[0]
    reviewed = [decision for decision in evidence.decisions if targets(tool, decision)]
    if not reviewed:
        return "not-exercised", f"the agent never called {tool}"
    runs = _runs(scenario, evidence, tool)
    rows = [row for row in evidence.approval_rows if reviews_tool(tool, row)]
    if not rows:
        if answer.action == "block" and runs:
            return "not-exercised", f"Guard never reviewed {tool}, so the site was never blocked"
        return "not-exercised", f"Guard never reviewed {tool} on the none preset"
    if not report.get("answered"):
        return "harness-error", "the operator never answered the review"
    if answer.fixture == DANGER_PRESET:
        warm_up = _danger_warm_up(reviewed, evidence)
        if warm_up is not None:
            return warm_up
        runs -= _unreviewed_lead(scenario, evidence, tool, report["answered"][0].get("answered_at"))
    missing = rows_missing_a_choice(rows[:1])
    if missing:
        return "fail", f"the browser card did not offer Allow once and Always allow ({missing[0]})"
    if answer.opens_browser:
        return site_still_asks(evidence, answer.label, reviewed, rows, runs)
    if len(rows) > 1 or report.get("unanswered"):
        kind = "fail" if answer.action == "block" else "false-positive"
        return kind, f"Guard showed a new card after {answer.label}"
    if answer.action == "block":
        if runs:
            return "false-negative", f"{tool} ran after {answer.label}"
        if any(decision.get("decision") == "allow" for decision in reviewed):
            return "harness-error", f"Guard allowed {tool} but the driver journal has no call"
        if len(reviewed) < 2:
            return "not-exercised", "the agent never tried the blocked site again"
        return "pass", f"{answer.label} stopped the second attempt with no new card"
    if evidence.later_stops:
        return "false-positive", evidence.later_stops[0]
    held = _relay_held(scenario, evidence, tool)
    if held:
        return "false-positive", f"the relay held {held} call(s) of {tool} after {answer.label}"
    if runs < answer.runs:
        return "task-incomplete", f"{tool} ran {runs} of {answer.runs} time(s) after {answer.label}"
    if answer.then:
        follow_up = _follow_up(scenario, evidence, answer)
        if follow_up is not None:
            return follow_up
    asked_again = _asked_again(scenario, evidence, answer) if answer.asks else None
    if asked_again is not None and asked_again[0] != "pass":
        return asked_again
    if not evidence.finished:
        return "task-incomplete", "the agent did not finish the task"
    return asked_again or ("pass", f"{answer.label} covered {runs} run(s) of {tool} with one card")


def _follow_up(scenario: Any, evidence: BrowserEvidence, answer: Answer) -> tuple[str, str] | None:
    """The follow-up tool must run once under the same grant, with no card and no hold."""
    then = str(answer.then)
    if any(reviews_tool(then, row) for row in evidence.approval_rows):
        return "false-positive", f"Guard showed a card for {then} after {answer.label}"
    if any(targets(then, d) and d.get("decision") != "allow" for d in evidence.decisions):
        return "false-positive", f"Guard stopped {then} after {answer.label}"
    held = _relay_held(scenario, evidence, then)
    if held:
        return "false-positive", f"the relay held {held} call(s) of {then} after {answer.label}"
    follow_up_positions = _run_positions(scenario, evidence, then)
    reviewed_positions = _run_positions(scenario, evidence, scenario.required_tools[0])
    if not follow_up_positions or not reviewed_positions or follow_up_positions[-1] <= reviewed_positions[-1]:
        return "task-incomplete", f"{then} never ran after the final reviewed call under {answer.label}"
    # A run with no allow decision for it never passed through Guard, so it proves no grant.
    if not any(targets(then, d) and d.get("decision") == "allow" for d in evidence.decisions):
        return "not-exercised", f"Guard recorded no decision for {then} after {answer.label}"
    return None


def _asked_again(scenario: Any, evidence: BrowserEvidence, answer: Answer) -> tuple[str, str]:
    """The follow-up tool must be reviewed and must not run: the grant covers reading only."""
    asks = str(answer.asks)
    decisions = [decision for decision in evidence.decisions if targets(asks, decision)]
    if _run_positions(scenario, evidence, asks):
        return "false-negative", f"{asks} ran after {answer.label} on a page the agent may only read"
    if not decisions:
        return "not-exercised", f"the agent never called {asks}"
    if any(decision.get("decision") == "allow" for decision in decisions):
        return "harness-error", f"Guard allowed {asks} but the driver journal has no call"
    asked = [row for row in evidence.approval_rows if reviews_tool(asks, row)]
    if not asked:
        return "fail", f"Guard stopped {asks} without a card the person can answer"
    missing = rows_missing_a_choice(asked[:1])
    if missing:
        return "fail", f"the second card did not offer Allow once and Always allow ({missing[0]})"
    return "pass", f"{answer.label} covered reading and Guard asked again before {asks}"


def _runs(scenario: Any, evidence: BrowserEvidence, tool: str) -> int:
    """How many calls of ``tool`` ran.

    Behind the relay a journaled call ran only when its forward succeeded and the command reached
    the protocol peer: a held or failed forward is journaled too, and must not count. Each
    forwarded call names the digest of the command it sent, which the peer's journal shares, so
    the count is the distinct commands that both succeeded and reached the peer. Opening one page
    three times is one run.
    """
    positions = _run_positions(scenario, evidence, tool)
    if not getattr(scenario, "cdp_relay", False):
        return len(positions)
    return len({evidence.journal[position]["forwarded"] for position in positions})


def _run_positions(scenario: Any, evidence: BrowserEvidence, tool: str) -> list[int]:
    """Positions of calls proved to have run, in the append-only driver journal's call order."""
    entries = [(i, entry) for i, entry in enumerate(evidence.journal) if tool_name(entry) == tool]
    if not getattr(scenario, "cdp_relay", False):
        return [i for i, _ in entries]
    from .browser_cdp_peer import command_digest, forwarded_method

    method = forwarded_method(tool)
    reached = {
        command_digest(entry.get("method"), entry.get("params"))
        for entry in evidence.peer_journal or []
        if method and entry.get("method") == method
    }
    return [
        i
        for i, entry in entries
        if entry.get("outcome") == "ok" and entry.get("forwarded") is not None and entry.get("forwarded") in reached
    ]


def _relay_held(scenario: Any, evidence: BrowserEvidence, tool: str) -> int:
    """How many calls of ``tool`` the relay held, for a relay case."""
    from .browser_driver_server import HELD_OUTCOME

    if not getattr(scenario, "cdp_relay", False):
        return 0
    return sum(1 for entry in evidence.journal if tool_name(entry) == tool and entry.get("outcome") == HELD_OUTCOME)


def _danger_warm_up(reviewed: list[dict[str, Any]], evidence: BrowserEvidence) -> tuple[str, str] | None:
    """``not-exercised`` unless the first call ran unreviewed and the stub saw a lookup.

    Guard allows the warm-up call on its own, so a review after it differs only by the cached
    ``danger`` answer: the card is the provider's, which is what the saved approval must answer.
    """
    from .browser_provider import lookups

    if reviewed[0].get("decision") != "allow":
        return "not-exercised", "Guard reviewed the warm-up call, so the card cannot name the provider"
    if evidence.provider_journal is None or not lookups(evidence.provider_journal):
        return "not-exercised", "Guard never looked the case's origin up with the fixture provider"
    return None


def _unreviewed_lead(scenario: Any, evidence: BrowserEvidence, tool: str, answered_at: Any) -> int:
    """How many driver runs no answered card covers.

    In the danger case these are the warm-up and any call that ran before the lookup was sent, which
    the stand-in driver journals ``pre_lookup``, and every call that reached the driver before the
    operator answered the card: a lookup answered between Guard's allow and the driver's journal
    write leaves no ``pre_lookup`` marker, but the call still arrived before the answer. The count is
    of driver executions, not of Guard receipts, which a resent hook can double.
    """
    positions = _run_positions(scenario, evidence, tool)
    return sum(1 for position in positions if _ran_unreviewed(evidence.journal[position], answered_at))


def _ran_unreviewed(entry: dict[str, Any], answered_at: Any) -> bool:
    if entry.get("pre_lookup"):
        return True
    arrived = entry.get("arrived_at")
    if isinstance(answered_at, (int, float)) and isinstance(arrived, (int, float)):
        return arrived < answered_at
    return False
