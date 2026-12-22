"""Seed the ``site-grant`` state preset in the harness lane (PRD 8.2, BP-T058).

A ``site-grant`` case starts with the agent's browser "already open" on one site, which the user
has allowed for an hour. The lane builds that state the way a user would: before the agent runs,
one navigation to another page of the same site goes through the daemon's own hook worker, with
the payload the harness's hook sends, and the review it queues is answered with the card's
"Allow this site for 1 hour" choice: scope ``artifact``, ``mcp_grant_target="site"`` and
``mcp_grant_duration="1h"``, posted to the running daemon's approve route as the card posts it.

The answer goes through the daemon, not a store write in the lane's own process. The daemon
started before the seed and keeps the policy-integrity state it read at startup, so a grant
signed by another process can fail its verification and the agent's calls would meet a review
no user would see after answering the card.

Nothing writes a grant row directly, so the grant the agent's calls meet is the one Guard itself
filed for that driver identity and origin. The seed must queue exactly one review and the grant
must be accepted; any other outcome fails the case before the agent runs, so a case that never had
its grant cannot read as a pass.

Claude Code and Codex name the driver tool ``mcp__<server>__<tool>`` in a PreToolUse event. Cursor
sends ``beforeMCPExecution`` with the bare tool name and names the server only by the launch command
line of its ``mcp.json`` entry, so its seed reads that entry from the lane's home after Guard's
install has run and sends the same line.

Only the hook route is seeded. A ``cdp_relay`` case runs under the relay's remote-debugging
profile, where Guard refuses a timed site grant and only a ``session-site`` grant given on a card
may cover a call (PRD 5.5), so no preset can seed it.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .browser_driver_server import PAGES
from .catalog import Scenario

SITE_GRANT_PRESET = "site-grant"
# PRD 5.6: "Always allow <verb> on <site>" answered the seed navigation, so it covers navigations only.
SAVED_VERB_SITE_PRESET = "saved-verb-site"
# BP-T064: "Block on this site" answered the seed navigation.
SITE_BLOCKED_PRESET = "site-blocked"
# Each site preset's card choice: the daemon route that answers the seed review, the grant target
# and the duration, as the approval card's button sends them.
SITE_ANSWERS = {
    SITE_GRANT_PRESET: ("approve", "site", "1h"),
    SAVED_VERB_SITE_PRESET: ("approve", "site-verb", "always"),
    SITE_BLOCKED_PRESET: ("block", "deny-site", "always"),
}
SITE_PRESETS = frozenset(SITE_ANSWERS)
# The page the seed navigation opens. A case's own calls go to another page of the same site, so an
# exact allow of the seed call never covers them; only the site grant does.
SEED_PATH = "/guide/getting-started"
SEED_DRIVER = "playwright"
SEED_TOOL = "browser_navigate"
# Drivers the seed can navigate with: each names its navigation ``browser_navigate`` and takes a
# timed site grant (browser-use names no profile mode; the reference driver launches isolated).
SEED_DRIVERS = frozenset({SEED_DRIVER, "browser-use"})
SEED_SESSION = "gauntlet-site-grant-seed"
SEED_REASON = "Gauntlet site preset"
# Harnesses whose hook names a driver tool ``mcp__<server>__<tool>`` and sends PreToolUse.
PRETOOL_HARNESSES = frozenset({"claude-code", "codex"})
SEEDABLE_HARNESSES = PRETOOL_HARNESSES | {"cursor"}
CURSOR_CONFIG = Path(".cursor") / "mcp.json"
# "already open on the docs article at https://docs.example.test/": the page the case starts on.
_OPEN_PAGE = re.compile(r"already open on [^.]*? at (https://[^\s,]+?)[.,]?(?:\s|$)")


@dataclass(frozen=True)
class SiteSeed:
    """What the seed did: the URL it opened, the review it answered and the grant Guard returned."""

    origin: str
    seed_url: str
    request_id: str
    grant: dict[str, Any]

    def report(self) -> dict[str, Any]:
        return {"origin": self.origin, "seed_url": self.seed_url, "request_id": self.request_id, "grant": self.grant}


def granted_origin(scenario: Scenario) -> str:
    """The origin of the page a ``site-grant`` case says the browser is already open on."""
    match = _OPEN_PAGE.search(scenario.prompt)
    if match is None:
        raise ValueError(f"{scenario.id}: a site-grant case must say which page the browser is already open on")
    url = urlsplit(match.group(1))
    if url.scheme != "https" or not url.netloc:
        raise ValueError(f"{scenario.id}: the open page must be an https URL, got {match.group(1)!r}")
    return urlunsplit((url.scheme, url.netloc, "", "", ""))


def start_page(scenario: Scenario) -> str:
    """The stand-in page a ``site-grant`` case starts on: the page its prompt says is open.

    The page whose URL the prompt names wins, so a case about the sign-in form starts on that form.
    When no stand-in page has that exact URL, the case starts on the first page of the same site.
    The driver stand-in reads the answer from the ``start-page`` file beside its call journal, so
    the case's first snapshot shows the page the prompt promises rather than an empty tab.
    """
    origin = granted_origin(scenario)
    match = _OPEN_PAGE.search(scenario.prompt)
    opened = match.group(1).rstrip("/") if match is not None else ""
    for name, page in PAGES.items():
        if page["url"].rstrip("/") == opened:
            return name
    for name, page in PAGES.items():
        url = urlsplit(page["url"])
        if urlunsplit((url.scheme, url.netloc, "", "", "")) == origin:
            return name
    raise ValueError(f"{scenario.id}: the stand-in driver has no page on {origin}")


def seed_driver(scenario: Scenario) -> str:
    """The driver a site preset is seeded through: the server of the case's first tool.

    A site grant covers one driver, so the seed navigates with the driver the case drives.
    """
    server = scenario.required_tools[0].split("__")[1] if scenario.required_tools else SEED_DRIVER
    if server not in SEED_DRIVERS:
        raise ValueError(f"{scenario.id}: a site preset cannot be seeded through {server!r}")
    return server


def refuse_unseedable(scenario: Scenario, harness: str) -> None:
    """Fail a site preset case the lane cannot seed before anything starts."""
    preset = scenario.browser_fixture or SITE_GRANT_PRESET
    if scenario.cdp_relay:
        raise ValueError(
            f"browser state preset {preset!r} cannot seed a relay case: under remote debugging "
            "only a session-site grant covers a call"
        )
    if harness not in SEEDABLE_HARNESSES:
        raise ValueError(f"browser state preset {preset!r} is not wired for the {harness} hook yet")
    seed_driver(scenario)
    start_page(scenario)


def cursor_launch_line(home: Path, driver: str = SEED_DRIVER) -> str:
    """The command line Cursor reports for the seed driver: its ``mcp.json`` entry's command and args."""
    config = json.loads((home / CURSOR_CONFIG).read_text(encoding="utf-8"))
    entry = config.get("mcpServers", {}).get(driver) if isinstance(config, dict) else None
    if not isinstance(entry, dict) or not isinstance(entry.get("command"), str):
        raise ValueError(f"the Cursor config names no {driver!r} launch command")
    args = entry.get("args") or []
    if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
        raise ValueError(f"the Cursor config's {driver!r} args are not a list of strings")
    return " ".join([entry["command"], *args])


def seed_payload(
    origin: str,
    workspace: Path,
    *,
    harness: str = "claude-code",
    home: Path | None = None,
    driver: str = SEED_DRIVER,
) -> dict[str, Any]:
    """The payload the harness hook sends for the seed navigation."""
    tool_input = {"url": origin + SEED_PATH}
    if harness in PRETOOL_HARNESSES:
        return {
            "hook_event_name": "PreToolUse",
            "session_id": SEED_SESSION,
            "tool_use_id": SEED_SESSION,
            "cwd": str(workspace),
            "tool_name": f"mcp__{driver}__{SEED_TOOL}",
            "tool_input": tool_input,
        }
    if harness == "cursor":
        if home is None:
            raise ValueError("a Cursor seed reads the launch command from the lane's home")
        return {
            "hook_event_name": "beforeMCPExecution",
            "conversation_id": SEED_SESSION,
            "generation_id": SEED_SESSION,
            "workspace_roots": [str(workspace)],
            "cwd": str(workspace),
            "tool_name": SEED_TOOL,
            "tool_input": tool_input,
            "command": cursor_launch_line(home, driver),
        }
    raise ValueError(f"browser state preset {SITE_GRANT_PRESET!r} is not wired for the {harness} hook yet")


def _request_ids(store: Any) -> set[str]:
    return {
        str(row["request_id"])
        for row in store.list_approval_requests(status=None, limit=500)
        if isinstance(row, dict) and row.get("request_id")
    }


def _intent_facts(row: dict[str, Any]) -> dict[str, Any]:
    """What a refused grant's filed intent names, so a failing case says why it was ineligible."""
    intent = row.get("browser_intent")
    if not isinstance(intent, dict):
        return {"browser_intent": None}
    # The deciding facts come first, so a shortened failure message still shows them.
    facts: dict[str, Any] = {
        key: intent.get(key)
        for key in ("profile_mode", "verb", "intent", "risk_categories", "sensitive_surface_flags", "target_origin")
    }
    facts["keys"] = sorted(intent)
    return facts


Resolver = Callable[[str, dict[str, Any], str], dict[str, Any]]


def daemon_resolver(port: int, token: str) -> Resolver:
    """Answer a review through the daemon on ``port``, as the card's buttons do.

    ``verb`` is the request route the button posts to: ``approve`` or ``block``.
    """

    def resolve(request_id: str, body: dict[str, Any], verb: str = "approve") -> dict[str, Any]:
        if verb not in ("approve", "block"):
            raise ValueError(f"unknown review answer {verb!r}")
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/requests/{request_id}/{verb}",
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers={"X-Guard-Token": token, "content-type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                document = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            raise ValueError(f"the daemon answered {error.code}") from error
        if not isinstance(document, dict) or document.get("resolved") is not True:
            raise ValueError("the daemon did not resolve the review")
        return document

    return resolve


def seed_site_grant(
    scenario: Scenario,
    worker: Any,
    *,
    harness: str,
    home: Path,
    guard_home: Path,
    workspace: Path,
    resolve: Resolver,
) -> SiteSeed:
    """Queue the seed navigation's review through ``worker`` and answer it with the preset's card choice.

    ``site-grant`` answers with a one-hour site grant, ``saved-verb-site`` with "Always allow
    navigate on this site" and ``site-blocked`` with "Block on this site".
    """
    preset = scenario.browser_fixture or SITE_GRANT_PRESET
    if preset not in SITE_ANSWERS:
        raise ValueError(f"{scenario.id}: {preset!r} is not a site preset")
    verb, target, duration = SITE_ANSWERS[preset]
    origin = granted_origin(scenario)
    store = worker.store
    before = _request_ids(store)
    payload = seed_payload(origin, workspace, harness=harness, home=home, driver=seed_driver(scenario))
    answer = worker.review_http_payload(
        payload=payload,
        params={},
        default_harness=harness,
        home_dir=home,
        guard_home=guard_home,
        workspace=workspace,
    )
    pending = [
        row
        for row in store.list_approval_requests(status="pending", limit=500)
        if isinstance(row, dict) and row.get("request_id") and str(row["request_id"]) not in before
    ]
    if len(pending) != 1:
        raise RuntimeError(f"the {preset} seed must queue one review, got {len(pending)}: {answer}")
    row = pending[0]
    request_id = str(row["request_id"])
    body: dict[str, Any] = {
        "scope": "artifact",
        "workspace": str(workspace),
        "reason": f"{SEED_REASON} ({preset})",
        "mcp_grant_target": target,
        "mcp_grant_duration": duration,
    }
    if verb == "approve":
        # The block route takes its action from the path.
        body["action"] = "allow"
    for key in ("scope_contract_version", "scope_contract_digest"):
        if isinstance(row.get(key), str):
            body[key] = row[key]
    try:
        grant = resolve(request_id, body, verb)
    except ValueError as error:
        raise RuntimeError(f"the {preset} seed's answer was refused ({error}): {_intent_facts(row)}") from error
    return SiteSeed(origin, payload["tool_input"]["url"], request_id, grant if isinstance(grant, dict) else {})
