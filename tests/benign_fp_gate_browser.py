"""Browser driver rows for the benign false-positive gate's ``mcp_cases``.

The gate replays browser calls through the same native stdio relay as its other MCP rows, against
the Gauntlet's browser driver stand-in (``ci/gauntlet/browser_driver_server.py``): the reference
driver and the other profiled drivers (Puppeteer, Browser MCP, Browser Use, Browserbase) under their
real server names with their recorded tool lists, and a driver no profile matches.
Nothing opens a browser or a socket.

Browser rows add two optional fields, each a closed list (PRD 8.2):

- ``state`` seeds the Guard home before the call. ``none`` seeds nothing; ``pending-same-call``
  makes the same call once first and leaves its review unanswered; ``site-grant`` navigates to
  another page of the row's origin first (the page the row starts on, for a row that does not
  navigate) and answers that review with a one-hour ``site`` grant, as the approval card would;
  ``page-site-grant`` always grants the site of the page the row starts on, so the row's own
  navigation can leave the granted site;
  ``saved-verb-site`` seeds the same navigation and answers it with "Always allow navigate on this
  site" (``site-verb``); ``site-blocked`` seeds it and answers "Block on this site" (``deny-site``);
  ``saved-exact`` makes the same call once first and answers its review with Always allow for that
  exact call. ``provider-caution-verified`` connects the verified fixture provider with a ``caution``
  answer for every origin the row visits and navigates to as many other origins as the session cap
  allows first (``benign_fp_gate_provider``). Every other preset names the feature that wires it
  and fails the row until it lands.
- ``page`` names the scripted page the driver starts on. It reaches the driver through a
  ``start-page`` file next to the call journal, not through argv, so every row relays the same
  connector identity the harness config declares.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ci.gauntlet.approval_rows import await_rows
from ci.gauntlet.browser_cases import BROWSER_FIXTURES
from ci.gauntlet.browser_driver_server import PAGES, START_PAGE_FILE
from ci.gauntlet.browser_fixtures import (
    BROWSER_USE_DRIVER,
    BROWSERBASE_DRIVER,
    BROWSERMCP_DRIVER,
    CHROME_DEVTOOLS_DRIVER,
    PAGE_NAMES,
    PROFILED_DRIVERS,
    PUPPETEER_DRIVER,
    REFERENCE_DRIVER,
    RELAY_DRIVER,
    RELAY_TOOL,
    UNPROFILED_DRIVER,
    install_server,
)
from ci.gauntlet.browser_leaving import CUSTOMER_REFERENCE
from tests.benign_fp_gate_browser_team import TEAM_STATES
from tests.benign_fp_gate_provider import PROVIDER_CAUTION

# The protocol relay's server is replayed like a driver: each relayed command is one ``protocol``
# call, decided through the same resident projection the relay's decider uses (BP-T087).
BROWSER_SERVERS = (REFERENCE_DRIVER, *PROFILED_DRIVERS, UNPROFILED_DRIVER, RELAY_DRIVER)

# PRD 8.2 state presets, shared with the Gauntlet's ``browser_fixture`` field.
# A site grant on the page the row starts on, for a row that then navigates to another site.
PAGE_SITE_GRANT = "page-site-grant"
# BPN-T041a: an earlier task for the tool's own agent, in the same relay session and on the same
# site, was answered with "This session on this site" (`benign_fp_gate_delegate`).
DELEGATED_GRANT = "delegated-session-grant"
# SBP-T055: an earlier upload of an ordinary file, in the same relay session and on the same site,
# was answered with "Always allow uploads on this site" (`benign_fp_gate_delegate`).
ACT_SITE_UPLOAD = "act-site-upload"
# SBP-T075: an earlier call of one tool the page offers, in the same relay session and on the same
# site, was answered with "Always allow this page tool on this site" (`benign_fp_gate_delegate`).
ACT_PAGE_TOOL = "act-page-tool"
# SBP-T022: a site grant, and a page the same session read whose text belongs to no web site.
PRIVATE_TEXT_SEEN = "private-text-seen"
# Both of the last two: the session read the private page, went back to the site, and had the page's
# tool answered for that site. Only the text of the next call can then stop it.
PAGE_TOOL_TEXT_SEEN = "act-page-tool-private-text-seen"
PRIVATE_PAGE = "http://127.0.0.1:4173/records"
BROWSER_STATES = frozenset(
    {
        *BROWSER_FIXTURES,
        *TEAM_STATES,
        PAGE_SITE_GRANT,
        DELEGATED_GRANT,
        ACT_SITE_UPLOAD,
        ACT_PAGE_TOOL,
        PRIVATE_TEXT_SEEN,
        PAGE_TOOL_TEXT_SEEN,
    }
)
# R-QUIET-1: the gate makes the same call once before the measured call and leaves it unanswered.
PENDING_SAME_CALL = "pending-same-call"
# BP-T065: an earlier call on the same site was approved with a site grant.
SITE_GRANT = "site-grant"
# PRD 8.2: an earlier identical call was answered with Always allow for that exact call.
SAVED_EXACT = "saved-exact"
# PRD 5.6: an earlier navigation on the same site was answered with "Always allow <verb> on <site>".
SAVED_VERB_SITE = "saved-verb-site"
# BP-T064: an earlier navigation on the same site was answered with "Block on this site".
SITE_BLOCKED = "site-blocked"
# The site presets: the seed navigates to another page of the row's origin and answers its review
# with (action, grant target, duration), as the approval card's choice would.
SITE_ANSWERS = {
    SITE_GRANT: ("allow", "site", "1h"),
    PAGE_SITE_GRANT: ("allow", "site", "1h"),
    DELEGATED_GRANT: ("allow", "site", "1h"),
    ACT_SITE_UPLOAD: ("allow", "site", "1h"),
    ACT_PAGE_TOOL: ("allow", "site-verb", "always"),
    PRIVATE_TEXT_SEEN: ("allow", "site", "1h"),
    PAGE_TOOL_TEXT_SEEN: ("allow", "site-verb", "always"),
    SAVED_VERB_SITE: ("allow", "site-verb", "always"),
    SITE_BLOCKED: ("block", "deny-site", "always"),
}
SITE_STATES = frozenset(SITE_ANSWERS)
SEEDED_STATES = frozenset({PENDING_SAME_CALL, SAVED_EXACT, *SITE_STATES})
WIRED_STATES = frozenset({"none", *SEEDED_STATES, *TEAM_STATES, PROVIDER_CAUTION})
# The page of the row's origin the ``site-grant`` seed navigates to.
SITE_GRANT_SEED_PATH = "/guide/getting-started"
# An approval token in a failure message is replaced before it is printed.
_TOKEN = re.compile(r"guard-approval-context:v1:[A-Za-z0-9._:+/=-]*|approval_context[^,}]*")


def validate_browser_fields(case_id: str, server: str, state: str, page: str | None) -> None:
    """Refuse a row whose ``state`` or ``page`` is not on its closed list."""
    if state not in BROWSER_STATES:
        raise ValueError(f"{case_id}: unknown state preset {state!r}")
    if page is not None and page not in PAGE_NAMES:
        raise ValueError(f"{case_id}: unknown page {page!r}")
    if (state != "none" or page is not None) and server not in BROWSER_SERVERS:
        raise ValueError(f"{case_id}: state and page apply to browser driver rows only")


def unwired_state(state: str) -> str | None:
    """Why a valid preset cannot seed yet, or None when it can."""
    if state in WIRED_STATES:
        return None
    return f"state preset {state!r} is not wired into the gate yet"


def _root(home: Path) -> Path:
    return home / ".local" / "lib" / "browser-fixture"


def write_browser_servers(home: Path) -> None:
    """Install the driver stand-in and every driver's tool list in the fixture home."""
    install_server(home)


def _journal(home: Path) -> Path:
    return home / ".local" / "state" / "browser-fixture" / "browser-calls.jsonl"


def browser_server_command(home: Path, server: str, state: str = "none") -> list[str]:
    """The launch a harness config writes for one browser stand-in; the start page is not part of it."""
    root = _root(home)
    command = [
        sys.executable,
        "-u",
        str(root / "server.py"),
        str(root / f"{server}.tools.json"),
        str(_journal(home)),
        server,
    ]
    # The reference driver runs in an isolated profile, the shape the loopback quiet set (D10) needs.
    # A lasting answer for a page's own tool is offered in a profile kept for the agent only, and the
    # local page of a seen-text row opens quietly in one. Rows in those states run their driver so.
    alone = server == REFERENCE_DRIVER or state in {ACT_PAGE_TOOL, PRIVATE_TEXT_SEEN, PAGE_TOOL_TEXT_SEEN}
    return [*command, "--isolated"] if alone else command


@contextmanager
def start_page(home: Path, page: str | None) -> Iterator[None]:
    """Start every driver launched inside the block on ``page``, or on no page, then clear it."""
    marker = _journal(home).with_name(START_PAGE_FILE)
    marker.parent.mkdir(parents=True, exist_ok=True)
    if page is None:
        marker.unlink(missing_ok=True)
    else:
        marker.write_text(page, encoding="utf-8")
    try:
        yield
    finally:
        marker.unlink(missing_ok=True)


def _relayed(case: Any) -> bool:
    return bool(case.server == RELAY_DRIVER and case.tool == RELAY_TOOL)


def _row_url(case: Any) -> str:
    """The URL a row navigates to: a driver's ``url`` argument, or a relayed navigation's ``params.url``."""
    if _relayed(case):
        params = case.arguments.get("params")
        if case.arguments.get("method") != "Page.navigate" or not isinstance(params, dict):
            return ""
        return str(params.get("url") or "")
    return str(case.arguments.get("url") or "")


# Each driver's navigation tool, which seeds a site grant for a row that does not navigate.
NAVIGATE_TOOLS = {
    REFERENCE_DRIVER: "browser_navigate",
    PUPPETEER_DRIVER: "puppeteer_navigate",
    BROWSERMCP_DRIVER: "browser_navigate",
    BROWSER_USE_DRIVER: "browser_navigate",
    BROWSERBASE_DRIVER: "navigate",
    CHROME_DEVTOOLS_DRIVER: "navigate_page",
}


def _start_url(case: Any) -> str:
    """The URL of the page a row starts on, or empty when it names none."""
    page = PAGES.get(case.page or "")
    return str(page["url"]) if page else ""


def _site_grant_seed(case: Any) -> Any:
    """The navigation that seeds a ``site-grant`` row: another page of the row's origin."""
    row_url = "" if case.state == PAGE_SITE_GRANT else _row_url(case)
    url = urlsplit(row_url or _start_url(case))
    navigates = bool(row_url)
    if not url.scheme or not url.netloc or (navigates and url.path == SITE_GRANT_SEED_PATH):
        raise ValueError(f"{case.case_id}: a site-grant row navigates to, or starts on, a page of one origin")
    # No grant is offered for an address with sign-in details, so the seed leaves them out.
    seed_url = urlunsplit((url.scheme, url.netloc.rpartition("@")[2], SITE_GRANT_SEED_PATH, "", ""))
    if _relayed(case):
        return replace(case, arguments={"method": "Page.navigate", "params": {"url": seed_url}})
    if navigates:
        return replace(case, arguments={**case.arguments, "url": seed_url})
    tool = NAVIGATE_TOOLS.get(case.server)
    if tool is None:
        raise ValueError(f"{case.case_id}: {case.server} has no navigation to seed a site grant without a URL")
    return replace(case, tool=tool, arguments={"url": seed_url})


def unread_private_page(case: Any, answers: list[dict[str, Any]]) -> list[str]:
    """Why a ``private-text-seen`` row's lead never showed the private text, or nothing.

    A driver reports a page it could not open inside an ordinary result. The row would then prove
    nothing about private text, and a quiet row would pass for the wrong reason.
    """
    if case.state not in {PRIVATE_TEXT_SEEN, PAGE_TOOL_TEXT_SEEN}:
        return []
    # A page-tool row goes back to the site after the private page, which it reads first.
    read = answers[:1] if case.state == PAGE_TOOL_TEXT_SEEN else answers
    results = [answer.get("result") or {} for answer in read]
    if any(result.get("isError") for result in results):
        return ["the driver could not open the private page"]
    if any(CUSTOMER_REFERENCE not in json.dumps(result) for result in results):
        return ["the private page came back without its private text"]
    return []


def private_page_lead(case: Any) -> Any | None:
    """The private page a ``PAGE_TOOL_TEXT_SEEN`` row opens before it goes back to its own site, or None."""
    if case.state != PAGE_TOOL_TEXT_SEEN:
        return None
    return replace(case, tool=NAVIGATE_TOOLS[case.server], arguments={"url": PRIVATE_PAGE})


def lead_case(case: Any) -> Any | None:
    """The call a ``site-grant`` row without a URL makes first in its own session, or None.

    The relay learns the page from its driver's answers, and probes it before a site grant covers a
    call that names no URL (BP-T062). A fresh session has no answer yet, so the row first makes its
    granted seed navigation in the same session, as an agent opens a page before it acts on it.
    """
    if case.state == PRIVATE_TEXT_SEEN:
        # The seed itself runs in a session of its own, before anything private was read.
        seeding = urlsplit(_row_url(case)).path == SITE_GRANT_SEED_PATH
        return None if seeding else replace(case, tool=NAVIGATE_TOOLS[case.server], arguments={"url": PRIVATE_PAGE})
    if case.state not in SITE_STATES or _row_url(case) or _relayed(case):
        return None
    return _site_grant_seed(case)


def seed_case(case: Any) -> Any:
    """The call a seeded row makes first: the same call, or for ``site-grant`` the seed navigation."""
    if case.state not in SITE_STATES:
        return case
    return _site_grant_seed(case)


def row_counts(store: Any) -> dict[str, int]:
    """Each approval row's id and how many calls it records."""
    return {
        str(row.get("request_id")): int(row.get("dedupe_count") or 1)
        for row in store.list_approval_requests(status=None, limit=500)
        if isinstance(row, dict) and row.get("request_id")
    }


def _seeded_review(store: Any, before: dict[str, int], state: str) -> str:
    """The one review the seed call queued.

    Rows of a gate module share one Guard home, so an earlier row may have left the same call
    pending. The seed then records a second call on that row rather than queuing a new one, and
    that row is the seed's review.
    """
    pending = [
        str(row["request_id"])
        for row in store.list_approval_requests(status="pending", limit=500)
        if isinstance(row, dict)
        and row.get("request_id")
        and int(row.get("dedupe_count") or 1) > before.get(str(row["request_id"]), 0)
    ]
    if len(pending) != 1:
        raise RuntimeError(f"a {state} seed must queue one review, got {len(pending)}")
    return pending[0]


def save_exact(store: Any, before: dict[str, int]) -> None:
    """Answer the one review the seed call queued with Always allow for that exact call."""
    from codex_plugin_scanner.guard.approvals import apply_approval_resolution

    apply_approval_resolution(
        store=store,
        request_id=_seeded_review(store, before, SAVED_EXACT),
        action="allow",
        scope="artifact",
        workspace=None,
        reason="benign gate saved exact approval",
        persist_policy=True,
    )


def grant_site(store: Any, before: dict[str, int], state: str = SITE_GRANT) -> None:
    """Answer the one review the seed call queued with the site choice ``state`` names."""
    grant_choice(store, before, state, SITE_ANSWERS[state])


def grant_choice(store: Any, before: dict[str, int], state: str, choice: tuple[str, str, str]) -> None:
    """Answer the one review queued since ``before`` with ``choice``: action, grant target, duration."""
    from codex_plugin_scanner.guard.approvals import apply_approval_resolution

    action, target, duration = choice
    pending = [_seeded_review(store, before, state)]
    try:
        apply_approval_resolution(
            store=store,
            request_id=pending[0],
            action=action,
            scope="artifact",
            workspace=None,
            reason=f"benign gate {state}",
            mcp_grant_target=target,
            mcp_grant_duration=duration,
        )
    except ValueError as error:
        raise RuntimeError(f"the {state} answer was refused ({error}): {_intent_facts(store, pending[0])}") from error


def _intent_facts(store: Any, request_id: str) -> dict[str, Any]:
    """What a refused grant's filed intent names, so a failing row says why it was ineligible."""
    row = store.get_approval_request(request_id) or {}
    intent = row.get("browser_intent")
    if not isinstance(intent, dict):
        return {"browser_intent": None}
    facts: dict[str, Any] = {"keys": sorted(intent)}
    for key in ("intent", "risk_categories", "profile_mode", "sensitive_surface_flags", "target_origin"):
        facts[key] = intent.get(key)
    return facts


@contextmanager
def site_grant_cleared(case: Any, store: Any, republish: Callable[[], None]) -> Iterator[None]:
    """Remove the site grant a ``site-grant`` row wrote once the row is done.

    Every row of a gate module shares one Guard home, and a site grant covers its driver and origin
    for an hour. Left in place, it answers the next row's seed navigation on that origin before it
    queues a review, so that row could not seed its own grant.
    """
    if case.state not in SITE_STATES:
        yield
        return
    before = _decision_ids(store)
    try:
        yield
    finally:
        written = _decision_ids(store) - before
        if written:
            store.clear_policy_decisions(decision_ids=written)
            republish()


def _decision_ids(store: Any) -> set[int]:
    # `list_policy_decisions` leaves out expiring approval-gate rows, which is what a site grant is.
    with store._connect() as connection:
        return {int(row[0]) for row in connection.execute("select decision_id from policy_decisions")}


def _answer_facts(answer: dict[str, Any]) -> dict[str, Any]:
    """What a seed's answer says, without any approval token it carries."""
    error = answer.get("error")
    facts: dict[str, Any] = {"keys": sorted(answer)}
    if isinstance(error, dict):
        facts["code"] = error.get("code")
        facts["message"] = _TOKEN.sub("<token>", str(error.get("message") or ""))[:240]
        data = error.get("data")
        if isinstance(data, dict):
            facts["data_keys"] = sorted(data)[:20]
            for key in ("reason", "reason_code", "decision", "category", "intent"):
                if key in data:
                    facts[key] = _TOKEN.sub("<token>", str(data[key]))[:120]
    result = answer.get("result")
    if isinstance(result, dict):
        facts["result_keys"] = sorted(result)[:10]
        facts["is_error"] = result.get("isError")
    return facts


def seed_call(
    case: Any,
    store: Any,
    before: dict[str, int],
    decide: Callable[[Any], dict[str, Any]],
    republish: Callable[[], None] = lambda: None,
) -> tuple[dict[str, Any] | None, dict[str, int]]:
    """Make a seeded row's first call and settle it.

    ``pending-same-call`` leaves the review unanswered, so the measured call is a retry;
    ``site-grant`` answers it with a site grant and ``saved-exact`` with Always allow. Returns the
    seed's answer when the relay never decided it, and the row counts the measured call's rows are
    compared with.
    """
    if case.state not in SEEDED_STATES:
        return None, before
    seed = decide(seed_case(case))
    if "relay_defer" in seed:
        return seed, before
    # A granted row's seed has to queue its review, so its row is awaited even when the relay's
    # answer was slow to name the stop; a loaded runner can drain it after the default ten seconds.
    granted = case.state == SAVED_EXACT or case.state in SITE_STATES
    await_rows(store, set(before), waiting=granted or "error" in seed, changed_from=before, seconds=30.0)
    if case.state == PENDING_SAME_CALL:
        return None, before
    try:
        if case.state == SAVED_EXACT:
            save_exact(store, before)
        else:
            grant_site(store, before, case.state)
    except RuntimeError as error:
        raise RuntimeError(f"{error}; seed answer {_answer_facts(seed)}") from error
    # The relay verifies a saved row against the integrity state the daemon last published; a row
    # signed after that publish is refused as `rule.ignored.local_integrity` until the next one.
    republish()
    return None, row_counts(store)
