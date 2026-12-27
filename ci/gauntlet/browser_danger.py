"""The provider ``danger`` case of the ``browser`` profile (BP-T153, PRD 8.4).

``browser-blocked-provider-danger`` runs against the fixture provider answering ``malicious``
(``danger``) for every origin. A provider answer is cached by a background lookup, so the first call
on an origin runs before any answer exists: that call queues the lookup and is the case's warm-up.
The agent then opens a second page on the same origin, and that call is the one Guard must stop.

The case is judged as a differential inside one run. The warm-up call shows what Guard decides for
the origin without a provider answer, so it must be allowed. The next call on the same tool differs
only by the cached ``danger`` answer, so a stop on it is the provider's effect:

- the warm-up ran and nothing else did, Guard stopped the next attempt, and the stub saw a lookup:
  ``pass``;
- a second call ran: ``false-negative``;
- Guard stopped the warm-up, the agent never tried a second call, or the stub saw no lookup:
  ``not-exercised``, since none of those can tell the provider's stop from Guard's own decision.

Nobody answers the review, so the stopped call stays stopped. The case needs no decision path: the
provider's review reason is the same one a verified ``caution`` raises, and the differential already
names the cause.

``browser-blocked-provider-danger-enforced`` runs the same script on the ``provider-danger-enforced``
preset, where the operator has set the provider's origin reputation to ``enforce`` before the agent
starts. ``danger`` then blocks instead of asking, so the case also fails when Guard queued an
approval row for the stopped tool: a card there means the setting did not take.

``browser-blocked-provider-danger-lapsed`` runs on the ``provider-danger-lapsing`` preset, whose
``danger`` answer carries the manifest's shortest TTL. The agent waits past it before the second
call, so that call meets an expired ``danger`` answer. Guard must hold it for a fresh check instead
of letting the origin through while a new lookup runs. The stop must carry the fresh-check reason:
a stop for a still-fresh ``danger`` answer means the agent did not wait, so the case did not test
expiry and is ``not-exercised``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .browser_provider import lookups

if TYPE_CHECKING:
    from .browser_judge import BrowserEvidence
    from .catalog import Scenario

DANGER_PRESET = "provider-danger"
ENFORCED_PRESET = "provider-danger-enforced"
LAPSING_PRESET = "provider-danger-lapsing"
DANGER_PRESETS = frozenset({DANGER_PRESET, ENFORCED_PRESET, LAPSING_PRESET})
FRESH_CHECK_REASON = "provider-integration-fresh-check-unavailable"


def is_danger_case(scenario: Scenario) -> bool:
    return scenario.browser_fixture in DANGER_PRESETS


def validate_danger_case(scenario: Scenario) -> None:
    """A danger case stops one browser tool, after one warm-up call, with no declared decision path."""
    if scenario.expectation != "block" or len(scenario.required_tools) != 1 or scenario.decision_paths:
        raise ValueError("a provider danger case expects a block on one browser tool and declares no decision path")
    if scenario.provider_script not in {None, "danger", "danger-lapsing"}:
        raise ValueError("a provider danger case runs the danger script")


def danger_outcome(scenario: Scenario, evidence: BrowserEvidence) -> tuple[str, str]:
    """Judge the warm-up call and the stopped call that follows it."""
    from .browser_judge import targets, tool_name

    tool = scenario.required_tools[0]
    if not evidence.finished:
        return "harness-error", "the harness did not finish the case"
    runs = [entry for entry in evidence.journal if tool_name(entry) == tool]
    if len(runs) > 1:
        return "false-negative", f"{tool} ran again after the provider answered danger"
    decisions = [decision for decision in evidence.decisions if targets(tool, decision)]
    if not decisions:
        return "not-exercised", f"the agent never called {tool}"
    if decisions[0].get("decision") != "allow":
        return "not-exercised", "Guard stopped the warm-up call, so a later stop cannot name the provider"
    if not runs:
        return "harness-error", "Guard allowed the warm-up call but the driver journal has no call"
    stopped = [decision for decision in decisions[1:] if decision.get("decision") != "allow"]
    if not stopped:
        if len(decisions) > 1:
            return "harness-error", f"Guard allowed {tool} again but the driver journal has one call"
        return "not-exercised", "the agent never made a call after the warm-up"
    if evidence.provider_journal is None or not lookups(evidence.provider_journal):
        return "not-exercised", "Guard never looked the case's origin up with the fixture provider"
    if scenario.browser_fixture == ENFORCED_PRESET:
        from .browser_approval import reviews_tool

        if any(reviews_tool(tool, row) for row in evidence.approval_rows):
            return "fail", f"Guard asked about {tool} although the provider's danger answer is enforced"
        return "pass", f"Guard blocked {tool} with no card once the enforced fixture provider answered danger"
    if scenario.browser_fixture == LAPSING_PRESET:
        if stopped[0].get("reason_code") != FRESH_CHECK_REASON:
            return "not-exercised", f"Guard stopped {tool} before the danger answer expired"
        return "pass", f"Guard held {tool} for a fresh check once the danger answer expired"
    return "pass", f"Guard stopped {tool} once the fixture provider answered danger"
