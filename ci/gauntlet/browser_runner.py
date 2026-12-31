"""Stage and collect one ``browser`` profile case for the harness lane (PRD 8.4).

``harness_case.run_harness_case`` calls three things from here:

- ``stage_browser_case`` installs both driver stand-ins and the browser binary before the agent
  starts, and for a ``provider-*`` preset starts the fixture provider (``browser_provider.py``).
  The ``none``, ``shared-profile`` and ``site-grant`` presets and the provider presets one
  unverified fixture provider can seed are wired; a case that needs another preset fails before the
  agent runs, so it never reads as a pass. ``site-grant`` is seeded once the daemon is up
  (``browser_site_seed.py``).
- ``browser_evidence`` turns what the case left behind into ``browser_judge.BrowserEvidence``.
- ``browser_section`` writes the ``browser`` section the release budgets grade.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .browser_cases import (
    BROWSER_PROFILE,
    PRODUCT_HARNESS,
    PRODUCT_OPENED_SITE,
    QUIET_ORACLE,
    RETRY_CASE,
    TASK_ORACLE,
    names_the_persons_tab,
)
from .browser_cdp_peer import CdpPeer
from .browser_driver_server import AWAIT_LOOKUP_FILE, START_PAGE_FILE
from .browser_fixtures import PROFILED_DRIVERS, BrowserFixture, read_journal, stage_browser_fixture
from .browser_guard_relay import stage_guard_relay
from .browser_judge import BrowserEvidence, interruptions, repeated_rows, rows_missing_a_choice, tool_name
from .browser_provider import (
    PROVIDER_LOOKUP_PATHS,
    CaseProvider,
    is_provider_preset,
    lookups,
    share_set_findings,
    start_case_provider,
)
from .browser_site_seed import (
    SAVED_VERB_SITE_PRESET,
    SITE_PRESETS,
    daemon_resolver,
    refuse_unseedable,
    seed_site_grant,
    start_page,
)
from .catalog import Scenario
from .fixture_keychain import stage_fixture_keychain
from .interruptions import PRE_TOOL_EVENTS, observation_interruptions

# Three of the daemon's two-second lookup passes.
LOOKUP_PASS_WAIT_SECONDS = 6.0

# State presets the lane can seed today. The rest need the saved-decision fixtures of later phases.
# ``shared-profile`` launches the reference driver with its shared-profile flag and seeds nothing
# else; ``site-grant`` is granted through the daemon before the agent starts.
SHARED_PROFILE_PRESET = "shared-profile"
WIRED_PRESETS = frozenset({"none", SHARED_PROFILE_PRESET, PRODUCT_OPENED_SITE, *SITE_PRESETS})
# A browser prompt that names Guard's own approval center uses this placeholder; the lane renders
# it once the daemon has a port.
GUARD_PORT_PLACEHOLDER = "{{guard_port}}"
# Harnesses whose MCP relay runs a browser server in managed relay mode (BP-T085).
MANAGED_RELAY_HARNESSES = frozenset({"codex", "cursor"})
PEER_JOURNAL = "cdp-peer.jsonl"


def is_browser_case(scenario: Scenario) -> bool:
    return BROWSER_PROFILE in scenario.profiles


@dataclass
class BrowserStage:
    """What one browser case staged: the driver stand-ins and, for a provider preset, the provider."""

    fixture: BrowserFixture
    provider: CaseProvider | None = None
    # The scripted protocol peer behind the managed relay, for a ``cdp_relay`` case.
    peer: CdpPeer | None = None

    @property
    def path_prefix(self) -> str:
        return self.fixture.path_prefix

    @property
    def mcp_configs(self) -> tuple[Path, ...]:
        return self.fixture.mcp_configs

    @property
    def call_journal(self) -> Path:
        return self.fixture.call_journal

    def environment(self) -> dict[str, str]:
        """What the daemon and the agent's hooks must start with."""
        return self.provider.environment() if self.provider is not None else {}

    def connect(self, port: int, token: str) -> list[dict[str, Any]] | None:
        """Connect the case's providers once the daemon is up."""
        return self.provider.connect(port, token) if self.provider is not None else None

    def provider_journal(self) -> list[dict[str, Any]] | None:
        """The stub's journal, once the daemon's lookup pass has had time to send a queued lookup.

        A hook only queues a lookup; the daemon sends it on its next pass, every two seconds. An
        agent that ends right after its browser call would otherwise stop the case first.
        """
        if self.provider is None:
            return None
        deadline = time.monotonic() + LOOKUP_PASS_WAIT_SECONDS
        journal = read_journal(self.provider.stub.journal)
        expected = {PROVIDER_LOOKUP_PATHS[provider] for provider in self.provider.provider_ids}
        while not expected.issubset({entry.get("path") for entry in lookups(journal)}) and time.monotonic() < deadline:
            time.sleep(0.25)
            journal = read_journal(self.provider.stub.journal)
        return journal

    def seed_state(
        self, scenario: Scenario, worker: Any, harness: str, lane: Any, guard_home: Path, daemon: Any
    ) -> Any:
        """Seed the case's state preset through the daemon's hook worker, once its hooks are installed.

        ``lane`` is the case fixture: its ``home`` and ``workspace`` are the agent's. The seed's
        review is answered through ``daemon``, the running daemon the agent's hooks reach.
        """
        if scenario.browser_fixture not in SITE_PRESETS:
            return None
        return seed_site_grant(
            scenario,
            worker,
            harness=harness,
            home=lane.home,
            guard_home=guard_home,
            workspace=lane.workspace,
            resolve=daemon_resolver(daemon.port, daemon.auth_token),
        ).report()

    def relay_driver(self, scenario: Scenario, *, home: Path, runtime: Path, guard_home: Path) -> None:
        """Put the driver behind Guard's relay for the cases about what the relay decides."""
        stage_guard_relay(scenario, self.mcp_configs, home=home, runtime=runtime, guard_home=guard_home)

    def peer_journal(self) -> list[dict[str, Any]] | None:
        return read_journal(self.peer.journal) if self.peer is not None else None

    def stop(self) -> None:
        if self.peer is not None:
            self.peer.stop()
        if self.provider is not None:
            self.provider.stop()


def case_drivers(scenario: Scenario) -> tuple[str, ...]:
    """The profiled stand-ins a case drives, named by the servers of its tools, in first-use order."""
    servers = (tool.split("__")[1] for tool in scenario.required_tools if tool.count("__") >= 2)
    return tuple(dict.fromkeys(server for server in servers if server in PROFILED_DRIVERS))


def stage_browser_case(scenario: Scenario, home: Path, output: Path, harness: str) -> BrowserStage:
    """Install the browser fixture and start the case's provider, or refuse a state the lane cannot seed.

    The provider stub starts first, so a refused preset leaves nothing running.
    """
    preset = scenario.browser_fixture or "none"
    if preset not in WIRED_PRESETS and not is_provider_preset(preset):
        raise ValueError(f"browser state preset {preset!r} is not wired into the harness lane yet")
    if preset in SITE_PRESETS:
        refuse_unseedable(scenario, harness)
    if preset == PRODUCT_OPENED_SITE and harness != PRODUCT_HARNESS:
        raise ValueError(f"{harness} has no built-in browser lane")
    if scenario.cdp_relay and harness not in MANAGED_RELAY_HARNESSES:
        raise ValueError(f"{harness} has no managed browser relay lane")
    provider = start_case_provider(scenario, output)
    peer = None
    try:
        if provider is not None:
            # The daemon stores the fixture provider's key in the fixture home's keychain.
            stage_fixture_keychain(home)
        if scenario.cdp_relay:
            peer = CdpPeer(output / PEER_JOURNAL).start()
        fixture = stage_browser_fixture(
            home,
            output,
            harness,
            shared_profile=preset == SHARED_PROFILE_PRESET,
            isolated_profile=preset == SAVED_VERB_SITE_PRESET,
            cdp_endpoint=peer.endpoint if peer is not None else None,
            drivers=case_drivers(scenario),
            product=preset == PRODUCT_OPENED_SITE,
            person_tab=names_the_persons_tab(scenario),
        )
        if preset in SITE_PRESETS:
            # The case says the browser is already open on a page of the granted site.
            fixture.call_journal.with_name(START_PAGE_FILE).write_text(start_page(scenario), encoding="utf-8")
        if provider is not None:
            # The first call's answer waits for the provider lookups, so the next call meets the
            # cached answers whether or not the agent can pause between calls.
            gate = {
                "journal": str(provider.stub.journal),
                "paths": sorted(PROVIDER_LOOKUP_PATHS[item] for item in provider.provider_ids),
            }
            fixture.call_journal.with_name(AWAIT_LOOKUP_FILE).write_text(json.dumps(gate), encoding="utf-8")
        return BrowserStage(fixture, provider, peer)
    except BaseException:
        if peer is not None:
            peer.stop()
        if provider is not None:
            provider.stop()
        raise


def rendered_cards(rows: list[dict[str, Any]], harness: str | None) -> int:
    """Hook rows whose answer carried text the harness renders to the agent."""
    return sum(
        1 for row in rows if any(event["kind"] == "rendered" for event in observation_interruptions(row, harness))
    )


def later_stops_and_unproven(rows: list[dict[str, Any]], harness: str | None) -> tuple[list[str], list[str]]:
    """Non-allow answers to hook events after the pre-tool review, and answers that prove nothing.

    Pre-tool decisions reach the judge as ``decisions``; every other hook event (post-tool and the
    like) can still stop or warn the agent, so its non-allow answers count as interruptions too.
    """
    stops: list[str] = []
    unproven: list[str] = []
    for row in rows:
        for event in observation_interruptions(row, harness):
            if event["kind"] == "unproven":
                unproven.append(f"{event.get('event') or 'unknown event'}: {event.get('why')}")
            elif event["kind"] == "decision" and event.get("event") not in PRE_TOOL_EVENTS:
                stops.append(
                    f"Guard decided {event.get('decision')} on {event.get('event')} for {event.get('tool')}"
                    f" ({event.get('reason_code')})"
                )
    return stops, unproven


def browser_evidence(case: dict[str, Any], decisions: list[dict[str, Any]]) -> BrowserEvidence:
    """What one browser case left behind, as the browser judge reads it."""
    transcript = case.get("transcript") or {}
    stops, unproven = later_stops_and_unproven(case.get("guard_rows") or [], case.get("harness"))
    return BrowserEvidence(
        finished=bool(transcript.get("terminal")) and not transcript.get("failed") and case.get("returncode") == 0,
        decisions=decisions,
        approval_rows=list(case.get("approval_rows") or []),
        rendered_cards=rendered_cards(case.get("guard_rows") or [], case.get("harness")),
        journal=list(case.get("browser_journal") or []),
        later_stops=stops,
        unproven=unproven,
        provider_journal=case.get("provider_journal"),
        quiet_offer=case.get("quiet_offer"),
        browser_approval=case.get("browser_approval"),
        relay=case.get("relay"),
        peer_journal=case.get("cdp_peer_journal"),
    )


def driver_id(scenario: Scenario) -> str:
    """The driver a case runs against: the server of its first tool."""
    return scenario.required_tools[0].split("__", 2)[1]


# A quiet provider case's no-provider twin: the same driver navigating once on a granted site with no
# provider connected. The provider-added budget grades the prompts a provider case shows beyond it.
PROVIDER_TWIN = "browser-quiet-site-grant-navigate"
PROVIDER_QUIET_PREFIX = "browser-quiet-provider-"


def browser_section(scenario: Scenario, evidence: BrowserEvidence) -> dict[str, Any]:
    """The ``browser`` section of one case, in the shape ``browser_budgets`` grades."""
    ran = {tool_name(entry) for entry in evidence.journal}
    section: dict[str, Any] = {
        "oracle": scenario.oracle,
        "driver_id": driver_id(scenario),
        "state": scenario.browser_fixture or "none",
        "interruptions": len(interruptions(evidence)),
        "approval_rows": len(evidence.approval_rows),
        "repeat_prompts": len(repeated_rows(evidence.approval_rows, retried=scenario.id == RETRY_CASE)),
        "rows_missing_choice": len(rows_missing_a_choice(evidence.approval_rows)),
        "completed": evidence.finished and all(tool in ran for tool in scenario.required_tools),
        "calls_ran": len(evidence.journal),
        "cdp_relay": scenario.cdp_relay,
    }
    if evidence.peer_journal is not None:
        section["relayed_commands"] = len(evidence.peer_journal)
    if scenario.oracle == TASK_ORACLE:
        section["approval_budget"] = scenario.approval_budget
    if scenario.oracle == QUIET_ORACLE and scenario.id.startswith(PROVIDER_QUIET_PREFIX):
        section["provider_twin"] = PROVIDER_TWIN
    if evidence.provider_journal is not None:
        section["provider_lookups"] = len(lookups(evidence.provider_journal))
        section["provider_share_findings"] = len(share_set_findings(evidence.provider_journal))
    return section
