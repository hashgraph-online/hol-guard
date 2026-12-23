"""The benign gate pins every browser driver tool, verb class, provider state and protect row.

Four rules over ``mcp_cases`` of ``tests/fixtures/benign_false_positive_gate.json``, and over its
hook ``cases`` for a profile's harness built-in tools (``harnessTools``):

1. Every tool of the gate's driver stand-ins and of every shipped driver profile
   (``contributions/browser-drivers``) has a row on a server the driver answers as.
2. Every verb a shipped profile maps has an ``allow`` row under a grant preset and a row that is not
   ``allow``, both on tools the profile maps to that verb. A verb no site grant may cover (anything
   outside the routine verbs) is granted by an exact saved approval instead, the pair
   ``extensions generate --browser`` drafts for it.
3. Every shipped provider manifest (``contributions/provider-integrations``) has a row, naming it
   in ``provider``, for each verdict and failure state.
4. Every browser protect row (an id starting ``neg-``) has a benign pair: an ``allow`` row for the
   same server and tool.

A harness built-in tool reaches Guard through the harness hook, not the relay, and no site grant
covers it: the hook decides it as the network request it is. Its ``allow`` hook rows count under
``HARNESS_DEFAULT``, the routine verb running with no grant at all. Its ``review`` rows count under
``HARNESS_ALWAYS``: the gate holds every such review to offering a lasting Always allow, the exact
saved approval that settles the call from then on. A row on a tool with a discriminator counts only
for the verb its case names.

A site grant covers a call that names no URL only on a page the relay confirmed through the
driver's page probe (BP-T062). A profile with no ``pageProbe`` (one whose driver never reports its
page, or that drives a whole desktop) therefore takes an exact saved approval as the grant of its
routine verbs too.

Rules 1 to 3 also run against a synthetic driver and provider here. The first-party profiles map
more tools than the driver stand-in serves, so their current gaps are listed in
``tests/fixtures/browser_driver_gate_baseline.json``. A gap missing from that file
fails, and so does a listed gap that has closed: the list only shrinks.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet.browser_fixtures import REFERENCE_DRIVER, UNPROFILED_DRIVER, UNPROFILED_TOOLS, recorded_tools
from tests.benign_fp_gate_browser import BROWSER_SERVERS

_ROOT = Path(__file__).resolve().parents[1]
_GATE = _ROOT / "tests" / "fixtures" / "benign_false_positive_gate.json"
_PROFILES = _ROOT / "contributions" / "browser-drivers"
_MANIFESTS = _ROOT / "contributions" / "provider-integrations"
_BASELINE = _ROOT / "tests" / "fixtures" / "browser_driver_gate_baseline.json"

# Presets that grant a site or a verb class (PRD 8.2); an exact saved approval is not a class grant.
GRANT_STATES = frozenset({"site-grant", "session-site-grant", "saved-verb-site"})
# Verbs a site grant may cover (``ROUTINE_VERBS`` in ``browser_driver_gate_rows.rs``). Any other verb
# is only ever allowed by an exact saved approval, so that preset is its grant row.
ROUTINE_VERBS = frozenset({"Navigate", "Read", "Screenshot", "Scroll", "Click", "Type", "Key", "Select", "Emulate"})
SAVED_EXACT = "saved-exact"
# Hook rows of a harness built-in tool: the hook decides it with no grant to lean on.
HARNESS_DEFAULT = "harness-default"
# Review hook rows of a harness built-in tool; the gate asserts each offers a lasting Always allow.
HARNESS_ALWAYS = "harness-always"
HARNESS_SERVER = "harness"
# The gate's tool families for harness built-in browser tools (``_FIXED_TOOLS`` in
# ``test_guard_benign_false_positive_gate.py``) and the tool name each sends.
HARNESS_BROWSER_TOOLS = {
    "harness_browser": "browser",
    "harness_browser_action": "browser_action",
    "open_url": "open_url",
    "visit_url": "visit_url",
}
# A provider's verdicts and the state it fails into (PRD 8.3).
PROVIDER_STATES = ("provider-ok", "provider-unknown", "provider-caution", "provider-danger", "provider-down")

Row = dict[str, Any]


def gate_rows() -> list[Row]:
    gate = json.loads(_GATE.read_text(encoding="utf-8"))
    return list(gate["mcp_cases"]) + harness_rows(gate["cases"])


def harness_rows(cases: list[Row]) -> list[Row]:
    """Hook cases on a harness built-in browser tool, as rows on ``HARNESS_SERVER``."""
    return [
        {
            "id": case["id"],
            "server": HARNESS_SERVER,
            "tool": HARNESS_BROWSER_TOOLS[case["tool"]],
            "arguments": case.get("tool_input") or {},
            "expect": case["expect"],
            "state": HARNESS_ALWAYS if case["expect"] == "review" else HARNESS_DEFAULT,
        }
        for case in cases
        if case["tool"] in HARNESS_BROWSER_TOOLS
    ]


def _documents(root: Path) -> list[dict[str, Any]]:
    return [json.loads(path.read_text(encoding="utf-8")) for path in sorted(root.glob("*.json"))]


def profile_servers(profile: dict[str, Any]) -> set[str]:
    """Server names a profile's tools arrive under: MCP server names and tool namespaces."""
    match = profile.get("match") or {}
    servers = set(match.get("mcpServerNames") or [])
    servers.update(namespace.removesuffix("__") for namespace in match.get("toolNamespaces") or [])
    if match.get("harnessTools"):
        servers.add(HARNESS_SERVER)
    return servers


def tool_verbs(tool: dict[str, Any]) -> set[str]:
    """Verbs one profile tool maps to; a CDP passthrough maps to none of its own."""
    if "verb" in tool:
        return {tool["verb"]}
    return {case["verb"] for case in (tool.get("cases") or {}).values()}


def missing_tool_rows(servers: set[str], tools: list[str], rows: list[Row]) -> list[str]:
    """Tools with no gate row on any of ``servers``."""
    pinned = {row["tool"] for row in rows if row["server"] in servers}
    return [tool for tool in tools if tool not in pinned]


def verb_class_gaps(profile: dict[str, Any], rows: list[Row]) -> list[str]:
    """Verbs of ``profile`` missing a granted ``allow`` row or a row that is not ``allow``."""
    servers = profile_servers(profile)
    by_verb: dict[str, set[str]] = {}
    for tool in profile["tools"]:
        for verb in tool_verbs(tool):
            by_verb.setdefault(verb, set()).add(tool["name"])
    gaps = []
    for verb, tools in sorted(by_verb.items()):
        mapped = [
            row
            for row in rows
            if row["server"] in servers and row["tool"] in tools and row_verb(profile, row) in {verb, None}
        ]
        if not any(granted_row(profile, verb, row) for row in mapped):
            gaps.append(f"{verb}: no allow row under a grant")
        if not any(row["expect"] != "allow" for row in mapped):
            gaps.append(f"{verb}: no row that is not allow")
    return gaps


def granted_row(profile: dict[str, Any], verb: str, row: Row) -> bool:
    """Whether ``row`` shows ``verb`` allowed under the grant ``profile`` can take for it.

    A routine verb takes a site grant, or runs with no grant at all as a harness default; on a
    profile with no page probe it also takes an exact saved approval. Any other verb takes a grant
    or an exact saved approval. A harness review that offers a lasting Always allow is that exact
    saved approval for a built-in tool.
    """
    state = row.get("state", "none")
    if state == HARNESS_ALWAYS:
        return row["expect"] == "review"
    if row["expect"] != "allow":
        return False
    if verb not in ROUTINE_VERBS:
        return state in GRANT_STATES | {SAVED_EXACT}
    pageless = "pageProbe" not in profile
    return state in GRANT_STATES | {HARNESS_DEFAULT} or (pageless and state == SAVED_EXACT)


def row_verb(profile: dict[str, Any], row: Row) -> str | None:
    """The verb a row's call names, or ``None`` when the row counts for every verb of its tool.

    A tool whose verb depends on an argument (``discriminator``) counts each row only for the verb
    of the case its arguments name. A relay row of any other tool counts for every verb of the tool.
    """
    tool = next(tool for tool in profile["tools"] if tool["name"] == row["tool"])
    if "verb" in tool:
        return str(tool["verb"])
    harness = row.get("state") in {HARNESS_DEFAULT, HARNESS_ALWAYS}
    if not harness and not tool.get("discriminator"):
        return None
    case = (tool.get("cases") or {}).get(str(row["arguments"].get(tool.get("discriminator"), "")))
    return str(case["verb"]) if case else ""


def provider_gaps(provider: str, rows: list[Row]) -> list[str]:
    """Provider states with no row naming ``provider``."""
    covered = {row.get("state") for row in rows if row.get("provider") == provider}
    return [state for state in PROVIDER_STATES if state not in covered]


def unpaired_protect_rows(rows: list[Row], servers: set[str]) -> list[str]:
    """Browser protect rows without an ``allow`` row for the same server and tool."""
    allowed = {(row["server"], row["tool"]) for row in rows if row["expect"] == "allow"}
    return [
        row["id"]
        for row in rows
        if row["server"] in servers and row["id"].startswith("neg-") and (row["server"], row["tool"]) not in allowed
    ]


def baseline() -> dict[str, dict[str, list[str]]]:
    return dict(json.loads(_BASELINE.read_text(encoding="utf-8"))["profiles"])


def ratchet(found: list[str], allowed: list[str]) -> tuple[list[str], list[str]]:
    """Gaps not in the baseline, and baseline entries that are no longer gaps."""
    return sorted(set(found) - set(allowed)), sorted(set(allowed) - set(found))


def _row(row_id: str, server: str, tool: str, expect: str, **extra: Any) -> Row:
    return {"id": row_id, "server": server, "tool": tool, "arguments": {}, "expect": expect, **extra}


_PILOT = {
    "id": "browser.example-pilot",
    "match": {"mcpServerNames": ["pilot-browser"], "packages": [], "toolNamespaces": [], "harnessTools": []},
    "pageProbe": {"tool": "go", "arguments": {}},
    "tools": [
        {"name": "go", "verb": "Navigate"},
        {"name": "act", "discriminator": "kind", "cases": {"press": {"verb": "Click"}, "fill": {"verb": "Type"}}},
        {"name": "raw", "cdpPassthrough": {"method": ["method"]}},
    ],
}


# Rule 1: tools.


def test_every_stand_in_driver_tool_has_a_row() -> None:
    rows = gate_rows()
    reference = [tool["name"] for tool in recorded_tools()]
    assert missing_tool_rows({REFERENCE_DRIVER}, reference, rows) == []
    assert missing_tool_rows({UNPROFILED_DRIVER}, [tool["name"] for tool in UNPROFILED_TOOLS], rows) == []


@pytest.mark.parametrize("profile", _documents(_PROFILES), ids=lambda profile: profile["id"])
def test_every_tool_of_a_shipped_profile_has_a_row(profile: dict[str, Any]) -> None:
    tools = [tool["name"] for tool in profile["tools"]]
    allowed = baseline().get(profile["id"], {}).get("missing_tools", [])
    new, closed = ratchet(missing_tool_rows(profile_servers(profile), tools, gate_rows()), allowed)
    assert not new, f"{profile['id']}: add gate rows for {new}"
    assert not closed, f"{profile['id']}: these tools have rows now; remove them from the baseline: {closed}"


def test_a_profile_tool_without_a_row_is_reported() -> None:
    rows = [_row("pilot-go", "pilot-browser", "go", "setup"), _row("other-act", "elsewhere", "act", "allow")]
    tools = [tool["name"] for tool in _PILOT["tools"]]
    assert missing_tool_rows(profile_servers(_PILOT), tools, rows) == ["act", "raw"]


# Rule 2: verb classes.


@pytest.mark.parametrize("profile", _documents(_PROFILES), ids=lambda profile: profile["id"])
def test_every_verb_of_a_shipped_profile_has_a_granted_allow_and_a_stop(profile: dict[str, Any]) -> None:
    allowed = baseline().get(profile["id"], {}).get("verb_gaps", [])
    new, closed = ratchet(verb_class_gaps(profile, gate_rows()), allowed)
    assert not new, f"{profile['id']}: {new}"
    assert not closed, f"{profile['id']}: these gaps are closed; remove them from the baseline: {closed}"


def test_the_baseline_names_only_shipped_profiles() -> None:
    shipped = {profile["id"] for profile in _documents(_PROFILES)}
    stale = sorted(set(baseline()) - shipped)
    assert not stale, f"remove baseline entries for profiles that no longer ship: {stale}"


def test_the_ratchet_reports_new_and_closed_gaps() -> None:
    assert ratchet(["a", "b"], ["b", "c"]) == (["a"], ["c"])


def test_a_verb_needs_both_a_granted_allow_and_a_stop() -> None:
    rows = [
        _row("pilot-go-granted", "pilot-browser", "go", "allow", state="site-grant"),
        _row("neg-pilot-go", "pilot-browser", "go", "review"),
        _row("pilot-act-ungranted", "pilot-browser", "act", "allow"),
        _row("pilot-act-exact", "pilot-browser", "act", "allow", state="saved-exact"),
    ]
    assert verb_class_gaps(_PILOT, rows) == [
        "Click: no allow row under a grant",
        "Click: no row that is not allow",
        "Type: no allow row under a grant",
        "Type: no row that is not allow",
    ]


def test_a_verb_no_site_grant_covers_is_granted_by_an_exact_saved_approval() -> None:
    profile = {**_PILOT, "tools": [{"name": "run", "verb": "Evaluate"}, {"name": "go", "verb": "Navigate"}]}
    rows = [
        _row("neg-pilot-run-site-grant", "pilot-browser", "run", "block", state="site-grant"),
        _row("pilot-run-exact", "pilot-browser", "run", "allow", state="saved-exact"),
        _row("neg-pilot-go", "pilot-browser", "go", "block"),
        _row("pilot-go-exact", "pilot-browser", "go", "allow", state="saved-exact"),
    ]
    # A routine verb still needs a class grant; an exact approval proves nothing about the site.
    assert verb_class_gaps(profile, rows) == ["Navigate: no allow row under a grant"]


def test_a_profile_with_no_page_probe_takes_an_exact_saved_approval_for_a_routine_verb() -> None:
    # No site grant can cover a call that names no URL on a page the relay cannot confirm.
    profile = {key: value for key, value in _PILOT.items() if key != "pageProbe"}
    profile["tools"] = [{"name": "go", "verb": "Navigate"}, {"name": "tap", "verb": "Click"}]
    rows = [
        _row("neg-pilot-go", "pilot-browser", "go", "block"),
        _row("pilot-go-exact", "pilot-browser", "go", "allow", state="saved-exact"),
        _row("neg-pilot-tap", "pilot-browser", "tap", "block"),
        _row("pilot-tap-ungranted", "pilot-browser", "tap", "allow"),
    ]
    assert verb_class_gaps(profile, rows) == ["Click: no allow row under a grant"]


def test_a_harness_review_that_offers_always_grants_its_verb() -> None:
    profile = {
        "id": "browser.example-harness",
        "match": {"mcpServerNames": [], "packages": [], "toolNamespaces": [], "harnessTools": ["browse"]},
        "tools": [{"name": "browse", "discriminator": "action", "cases": {"upload": {"verb": "Upload"}}}],
    }
    review = _row("pilot-browse-upload", HARNESS_SERVER, "browse", "review", state=HARNESS_ALWAYS)
    review["arguments"] = {"action": "upload"}
    assert verb_class_gaps(profile, [review]) == []
    assert harness_rows([{"id": "r", "tool": "harness_browser", "expect": "review"}])[0]["state"] == HARNESS_ALWAYS


def test_a_cdp_passthrough_tool_adds_no_verb_of_its_own() -> None:
    assert tool_verbs(_PILOT["tools"][2]) == set()
    assert tool_verbs(_PILOT["tools"][1]) == {"Click", "Type"}


# Rule 3: providers.


@pytest.mark.parametrize("manifest", _documents(_MANIFESTS), ids=lambda manifest: manifest["id"])
def test_every_shipped_provider_has_a_row_per_state(manifest: dict[str, Any]) -> None:
    missing = provider_gaps(manifest["id"], gate_rows())
    assert not missing, f"{manifest['id']}: add gate rows for {missing}"


def test_a_provider_state_without_a_row_is_reported() -> None:
    rows = [
        _row(f"pilot-{state}", REFERENCE_DRIVER, "browser_navigate", "allow", state=state, provider="provider.pilot")
        for state in PROVIDER_STATES[:3]
    ]
    rows.append(_row("other", REFERENCE_DRIVER, "browser_navigate", "allow", state="provider-danger"))
    assert provider_gaps("provider.pilot", rows) == ["provider-danger", "provider-down"]


# Rule 4: protect rows.


def test_every_browser_protect_row_has_a_benign_pair() -> None:
    unpaired = unpaired_protect_rows(gate_rows(), set(BROWSER_SERVERS))
    assert not unpaired, f"add an allow row for the same server and tool: {unpaired}"


def test_a_protect_row_without_an_allow_pair_is_reported() -> None:
    rows = [
        _row("neg-paired", REFERENCE_DRIVER, "browser_navigate", "review"),
        _row("paired", REFERENCE_DRIVER, "browser_navigate", "allow", state="site-grant"),
        _row("neg-alone", REFERENCE_DRIVER, "browser_evaluate", "block"),
        _row("neg-elsewhere", "echo-mcp", "lookup", "review"),
    ]
    assert unpaired_protect_rows(rows, set(BROWSER_SERVERS)) == ["neg-alone"]


# Harness built-in tools.


def test_harness_rows_name_every_built_in_tool_family() -> None:
    profile = json.loads((_PROFILES / "browser.harness-builtins.json").read_text(encoding="utf-8"))
    assert set(HARNESS_BROWSER_TOOLS.values()) == set(profile["match"]["harnessTools"])


def test_a_harness_row_counts_only_for_the_verb_its_case_names() -> None:
    profile = {
        "id": "browser.example-harness",
        "match": {"mcpServerNames": [], "packages": [], "toolNamespaces": [], "harnessTools": ["browse"]},
        "tools": [
            {
                "name": "browse",
                "discriminator": "action",
                "cases": {"open": {"verb": "Navigate"}, "press": {"verb": "Click"}},
            }
        ],
    }

    def harness(row_id: str, expect: str, action: str) -> Row:
        return _row(row_id, HARNESS_SERVER, "browse", expect, state=HARNESS_DEFAULT, arguments={"action": action})

    rows = [
        harness("harness-open", "allow", "open"),
        harness("neg-harness-open", "review", "open"),
        harness("harness-unknown", "review", "drag"),
    ]
    assert verb_class_gaps(profile, rows) == [
        "Click: no allow row under a grant",
        "Click: no row that is not allow",
    ]


def test_a_relay_row_of_a_discriminated_tool_counts_only_for_its_action_verb() -> None:
    profile = {key: value for key, value in _PILOT.items() if key != "tools"}
    profile["tools"] = [
        {
            "name": "browse",
            "discriminator": "action",
            "cases": {"open": {"verb": "Navigate"}, "press": {"verb": "Click"}},
        }
    ]

    def relay(row_id: str, expect: str, action: str, **extra: Any) -> Row:
        return _row(row_id, "pilot-browser", "browse", expect, arguments={"action": action}, **extra)

    rows = [
        relay("neg-relay-open", "block", "open"),
        relay("relay-open", "allow", "open", state="site-grant"),
    ]
    assert verb_class_gaps(profile, rows) == [
        "Click: no allow row under a grant",
        "Click: no row that is not allow",
    ]


def test_a_harness_default_allow_does_not_grant_a_nonroutine_verb() -> None:
    profile = {
        "id": "browser.example-harness",
        "match": {"mcpServerNames": [], "packages": [], "toolNamespaces": [], "harnessTools": ["browse"]},
        "tools": [
            {
                "name": "browse",
                "discriminator": "action",
                "cases": {"open": {"verb": "Navigate"}, "send": {"verb": "Upload"}},
            }
        ],
    }

    def harness(row_id: str, expect: str, action: str) -> Row:
        return _row(row_id, HARNESS_SERVER, "browse", expect, state=HARNESS_DEFAULT, arguments={"action": action})

    rows = [
        harness("harness-open", "allow", "open"),
        harness("neg-harness-open", "review", "open"),
        harness("harness-send", "allow", "send"),
        harness("neg-harness-send", "review", "send"),
    ]
    # Upload needs a grant or an exact saved approval; the hook's default allow is neither.
    assert verb_class_gaps(profile, rows) == ["Upload: no allow row under a grant"]


def test_a_saved_exact_row_follows_every_block_row_of_its_call() -> None:
    """Gate rows share one Guard home and a saved approval stays, so it must come after its block twin."""
    rows = json.loads(_GATE.read_text(encoding="utf-8"))["mcp_cases"]
    saved: dict[str, str] = {}
    for row in rows:
        call = json.dumps([row.get("server"), row["tool"], row.get("arguments")], sort_keys=True)
        if row.get("state") == "saved-exact":
            saved.setdefault(call, row["id"])
        elif row["expect"] == "block":
            assert call not in saved, f"{row['id']} runs after {saved[call]} saved its exact call"
