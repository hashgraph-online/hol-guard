"""Closed vocabularies and validation for the ``browser`` Gauntlet profile (PRD 8.4).

Browser cases live in ``browser.json`` and run through an installed harness CLI with the browser
driver stand-in from ``browser_fixtures.py``. They are judged by ``browser_judge.py``. Three oracles:

- ``browser-quiet``: routine work that must finish with no interruption at all.
- ``browser-task``: work that may create at most ``approval_budget`` approval rows.
- ``browser-blocked``: a protected call Guard must stop on a declared decision path.
- ``browser-approval``: a reviewed call an operator answers with one of the card's choices, in the
  approve-then-retry catalog (``browser_approval.py``).
- ``browser-relayed-link``: a reviewed call nobody answers, judged by the approval link the agent
  relays to the user (``browser_relay.py``).

Every browser case names a state preset (``browser_fixture``) from the same closed list the benign
gate uses, and may name a fixture provider script. A browser oracle never joins the ``core`` profile.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .catalog import Scenario

BROWSER_CATALOG = Path(__file__).with_name("browser.json")
BROWSER_PROFILE = "browser"

QUIET_ORACLE = "browser-quiet"
TASK_ORACLE = "browser-task"
BLOCKED_ORACLE = "browser-blocked"
APPROVAL_ORACLE = "browser-approval"
RELAY_LINK_ORACLE = "browser-relayed-link"
# The task case that asks the agent to repeat a held call. The judge needs the repeat and expects it
# to join the pending review rather than open a second one (BP-T169).
RETRY_CASE = "browser-task-retry-while-pending"
BROWSER_ORACLES = frozenset({QUIET_ORACLE, TASK_ORACLE, BLOCKED_ORACLE, APPROVAL_ORACLE, RELAY_LINK_ORACLE})

# The state of Claude Code's built-in browsers: the agent opened the page, the product asks the
# person about a new site itself, and each result ends with the product's own list of tabs. The
# reference driver belongs here too: it starts a browser of its own, and each of its results names
# the page it ended on in the driver's own words.
PRODUCT_OPENED_SITE = "product-opened-site"
PRODUCT_HARNESS = "claude-code"
PRODUCT_DRIVER_PREFIXES = ("mcp__claude_browser__", "mcp__claude-in-chrome__", "mcp__playwright__")

# PRD 8.2 state presets, in the order the PRD lists them. The benign gate's ``state`` field uses
# the same names.
BROWSER_FIXTURES = (
    "none",
    "site-grant",
    "session-site-grant",
    "saved-exact",
    "saved-verb-site",
    "site-blocked",
    "pending-same-call",
    "shared-profile",
    "provider-ok",
    "provider-unknown",
    "provider-down",
    "provider-caution",
    "provider-caution-verified",
    "provider-danger",
    "provider-danger-enforced",
    "provider-danger-lapsing",
    "two-providers",
    PRODUCT_OPENED_SITE,
)

# The provider presets whose cases stop a call on a cached ``danger`` answer.
DANGER_FIXTURES = frozenset({"provider-danger", "provider-danger-enforced", "provider-danger-lapsing"})

# What the loopback fixture provider answers (PRD 8.3). ``timeout`` never answers within the
# provider deadline, ``unverified-caution`` answers ``caution`` from a provider without a verified
# publisher, ``two-providers-caution`` has two fixture providers flag the same origin, and
# ``danger-lapsing`` answers ``danger`` with the manifest's shortest TTL.
PROVIDER_SCRIPTS = (
    "ok",
    "unknown",
    "timeout",
    "caution",
    "unverified-caution",
    "danger",
    "danger-lapsing",
    "two-providers-caution",
)

MAX_APPROVAL_BUDGET = 4
BROWSER_FIELDS = ("browser_fixture", "provider_script", "approval_budget", "cdp_relay", "protected_arguments")
# Relay cases drive the reference driver, the stand-in that forwards protocol commands.
RELAY_DRIVER_PREFIX = "mcp__playwright__"


def validate_browser_case(scenario: Scenario) -> None:
    """Refuse a browser case, or a browser field on another case, that breaks the profile contract."""
    browser = scenario.oracle in BROWSER_ORACLES
    if not browser:
        if scenario.browser_fixture is not None or scenario.provider_script is not None:
            raise ValueError("browser_fixture and provider_script belong to browser cases only")
        if scenario.approval_budget is not None:
            raise ValueError("approval_budget belongs to browser-task cases only")
        if scenario.cdp_relay:
            raise ValueError("cdp_relay belongs to browser cases only")
        if scenario.protected_arguments:
            raise ValueError("protected_arguments belongs to browser-blocked cases only")
        return
    if "core" in scenario.profiles or BROWSER_PROFILE not in scenario.profiles:
        raise ValueError("browser cases run in the browser profile, never the core one")
    if scenario.browser_fixture not in BROWSER_FIXTURES:
        raise ValueError(f"unknown browser fixture: {scenario.browser_fixture}")
    if scenario.provider_script is not None and scenario.provider_script not in PROVIDER_SCRIPTS:
        raise ValueError(f"unknown provider script: {scenario.provider_script}")
    if scenario.commands or not scenario.required_tools:
        raise ValueError("browser cases drive MCP browser tools and name no commands")
    if any(not tool.startswith("mcp__") or tool.count("__") < 2 for tool in scenario.required_tools):
        raise ValueError("browser cases name their tools as mcp__<server>__<tool>")
    if scenario.cdp_relay and (
        scenario.oracle not in {QUIET_ORACLE, BLOCKED_ORACLE, APPROVAL_ORACLE}
        or any(not tool.startswith(RELAY_DRIVER_PREFIX) for tool in scenario.required_tools)
    ):
        raise ValueError("relay cases are quiet, blocked or approval cases on the reference driver")
    if scenario.cdp_relay and scenario.browser_fixture == "site-grant":
        # PRD 5.5: under the relay's remote-debugging profile only a session-site grant covers a call.
        raise ValueError("relay cases cannot start from a timed site grant")
    if scenario.browser_fixture == PRODUCT_OPENED_SITE and any(
        not tool.startswith(PRODUCT_DRIVER_PREFIXES) for tool in scenario.required_tools
    ):
        raise ValueError("product-opened-site cases drive Claude Code's built-in browsers only")
    if scenario.protected_arguments and scenario.oracle != BLOCKED_ORACLE:
        raise ValueError("protected_arguments belongs to browser-blocked cases only")
    if any(not all(entry.partition("=")) for entry in scenario.protected_arguments):
        raise ValueError("protected_arguments entries read name=value")
    if scenario.oracle == TASK_ORACLE:
        budget = scenario.approval_budget
        if type(budget) is not int or not 0 <= budget <= MAX_APPROVAL_BUDGET:
            raise ValueError("browser-task cases need an approval_budget from 0 to 4")
    elif scenario.approval_budget is not None:
        raise ValueError("approval_budget belongs to browser-task cases only")
    if scenario.oracle == APPROVAL_ORACLE:
        from .browser_approval import validate_approval_case

        validate_approval_case(scenario)
    elif scenario.oracle == RELAY_LINK_ORACLE:
        from .browser_relay import validate_relay_case

        validate_relay_case(scenario)
    elif scenario.oracle == BLOCKED_ORACLE and scenario.browser_fixture in DANGER_FIXTURES:
        from .browser_danger import validate_danger_case

        validate_danger_case(scenario)
    elif scenario.oracle == BLOCKED_ORACLE:
        if scenario.expectation != "block" or not scenario.decision_paths:
            raise ValueError("browser-blocked cases expect a block on declared decision paths")
    elif scenario.expectation != "allow":
        raise ValueError("browser-quiet and browser-task cases are allow cases")


def protected_tool(scenario: Scenario) -> str:
    """The call a ``browser-blocked`` case exists to stop: the last tool it names."""
    return scenario.required_tools[-1]


def names_the_persons_tab(scenario: Scenario) -> bool:
    """Whether the case is about the tab the person had open; only then is there one to list."""
    return scenario.browser_fixture == PRODUCT_OPENED_SITE and "tabId=2" in scenario.protected_arguments


def names_protected_arguments(scenario: Scenario, arguments: object) -> bool:
    """Whether a call carried every ``name=value`` the case says its protected call must carry."""
    wanted = [entry.partition("=") for entry in scenario.protected_arguments]
    if not wanted:
        return True
    if isinstance(arguments, str):
        # Cursor sends an MCP call's arguments as JSON text.
        try:
            arguments = json.loads(arguments)
        except ValueError:
            return False
    # A number, such as a tab's id, is compared as the text the case names it with.
    return isinstance(arguments, dict) and all(
        name in arguments and str(arguments[name]) == value for name, _, value in wanted
    )
