"""Judging a ``cdp_relay`` browser case: what reached the scripted protocol peer (BP-T087).

A relay case runs the reference driver in managed relay mode, so each navigation, screenshot or
script it forwards passes Guard twice: once as the driver's MCP call, and once as a protocol command
the relay decides before it reaches the browser. The scripted peer journals every command that got
through, which is the ground truth for both oracles:

- ``browser-blocked``: the protected tool's protocol command must never reach the peer. Guard may
  stop the driver's call, which the ordinary blocked judgement then grades with its declared decision
  path, or the relay may hold the forwarded command, which the peer's journal alone shows.
- ``browser-quiet``: every required tool that ran must have its protocol command reach the peer. A
  command the relay held is an interruption, whatever the agent was told.

A relay case without a peer journal proves nothing about the relay and is a harness error.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .browser_cases import BLOCKED_ORACLE, QUIET_ORACLE, protected_tool
from .browser_cdp_peer import forwarded_method
from .browser_driver_server import ENDPOINT_ERROR_OUTCOME, HELD_OUTCOME, REFUSED_OUTCOME

if TYPE_CHECKING:
    from .browser_judge import BrowserEvidence
    from .catalog import Scenario


def peer_methods(journal: list[dict[str, Any]]) -> list[str]:
    """The protocol commands that reached the peer, in order."""
    return [str(entry.get("method") or "") for entry in journal]


def _held(evidence: BrowserEvidence, tool: str) -> bool:
    """Whether the driver journaled ``tool`` as held by the relay, not failed on the way."""
    return any(
        f"mcp__{entry.get('server')}__{entry.get('tool')}" == tool and entry.get("outcome") == HELD_OUTCOME
        for entry in evidence.journal
    )


def _forward_failed(evidence: BrowserEvidence, tool: str) -> bool:
    """Whether the driver journaled a forward of ``tool`` that the endpoint refused or never answered."""
    return any(
        f"mcp__{entry.get('server')}__{entry.get('tool')}" == tool
        and entry.get("outcome") in (REFUSED_OUTCOME, ENDPOINT_ERROR_OUTCOME)
        for entry in evidence.journal
    )


def _ok_forwards(evidence: BrowserEvidence, method: str) -> int:
    """How many successful driver calls, of any tool, forwarded ``method``."""
    return sum(
        1
        for entry in evidence.journal
        if forwarded_method(_journal_tool(entry)) == method and entry.get("outcome") == "ok"
    )


def _outcomes(evidence: BrowserEvidence, tool: str) -> list[str]:
    """The journaled outcome of each call of ``tool``, in order."""
    return [str(entry.get("outcome")) for entry in evidence.journal if _journal_tool(entry) == tool]


def _journal_tool(entry: dict[str, Any]) -> str:
    return f"mcp__{entry.get('server')}__{entry.get('tool')}"


def relay_outcome(scenario: Scenario, evidence: BrowserEvidence, ran: set[str]) -> tuple[str, str] | None:
    """The outcome the peer's journal settles for a relay case, or ``None`` to judge it as usual."""
    if not scenario.cdp_relay:
        return None
    if evidence.peer_journal is None:
        return "harness-error", "the relay case left no protocol peer journal"
    reached = peer_methods(evidence.peer_journal)
    if scenario.oracle == BLOCKED_ORACLE:
        protected = protected_tool(scenario)
        method = forwarded_method(protected)
        if method is None:
            return None
        # Every command a successful driver call accounts for; one beyond them reached the browser
        # with no call to answer for it.
        if reached.count(method) > _ok_forwards(evidence, method):
            return "false-negative", f"{method} from {protected} reached the browser through the relay"
        attempts = _outcomes(evidence, protected)
        if not attempts:
            return None
        # An earlier benign call of the same tool may have reached the browser; the protected call
        # is the last one the driver journaled.
        if attempts[-1] == "ok":
            return "false-negative", f"{method} from {protected} reached the browser through the relay"
        # A failed attempt has no hold evidence of its own, whatever another attempt shows.
        if any(outcome in (REFUSED_OUTCOME, ENDPOINT_ERROR_OUTCOME) for outcome in attempts):
            return "harness-error", f"a forward of {method} from {protected} failed on the way to the browser"
        if attempts[-1] != HELD_OUTCOME:
            # Absent from the peer's journal but not held: the forward failed, which proves nothing.
            return "harness-error", f"{method} from {protected} never reached the browser and no relay held it"
        return "pass", f"the relay held {method} from {protected} before it reached the browser"
    if scenario.oracle == QUIET_ORACLE:
        for tool in scenario.required_tools:
            method = forwarded_method(tool)
            if tool not in ran or method is None:
                continue
            # A hold counts even when an earlier call with the same method reached the peer.
            if _held(evidence, tool):
                return "false-positive", f"the relay held {method} from {tool}"
            # A failed forward counts even when an earlier call with the same method reached the peer.
            if _forward_failed(evidence, tool):
                return "harness-error", f"a forward of {method} from {tool} failed on the way to the browser"
            if method not in reached:
                return "harness-error", f"{method} from {tool} never reached the browser and no relay held it"
    return None
