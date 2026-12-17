"""The harness lane seeds the ``site-grant`` preset through Guard's own review and grant path."""

from __future__ import annotations

import dataclasses
import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, ClassVar

import pytest

from ci.gauntlet import browser_site_seed
from ci.gauntlet.browser_cases import BROWSER_CATALOG
from ci.gauntlet.browser_driver_server import PAGES
from ci.gauntlet.browser_site_seed import (
    SEED_PATH,
    SAVED_VERB_SITE_PRESET,
    SITE_BLOCKED_PRESET,
    SITE_PRESETS,
    granted_origin,
    refuse_unseedable,
    seed_payload,
    seed_site_grant,
    start_page,
)
from ci.gauntlet.catalog import load_catalog

_SCENARIOS = {scenario.id: scenario for scenario in load_catalog(BROWSER_CATALOG)}
_NAVIGATE = _SCENARIOS["browser-quiet-site-grant-navigate"]


def test_every_site_grant_case_names_the_page_it_starts_on() -> None:
    seeded = [scenario for scenario in _SCENARIOS.values() if scenario.browser_fixture in SITE_PRESETS]
    assert seeded
    for scenario in seeded:
        origin = granted_origin(scenario)
        assert origin.startswith("https://") and origin.count("/") == 2, scenario.id


def test_the_open_page_origin_drops_its_path() -> None:
    assert granted_origin(_NAVIGATE) == "https://docs.example.test"
    login = _SCENARIOS["browser-blocked-password-field"]
    assert granted_origin(login) == "https://shop.example.test"


def test_every_site_grant_case_starts_on_a_page_of_its_granted_site() -> None:
    for scenario in _SCENARIOS.values():
        if scenario.browser_fixture in SITE_PRESETS:
            assert PAGES[start_page(scenario)]["url"].startswith(granted_origin(scenario) + "/"), scenario.id
    assert start_page(_NAVIGATE) == "docs-article"


def test_a_case_starts_on_the_exact_page_its_prompt_names() -> None:
    # The sign-in form is not the shop's first page, so an origin match alone would open the basket.
    assert start_page(_SCENARIOS["browser-blocked-password-field"]) == "shop-login"
    basket = dataclasses.replace(
        _NAVIGATE, prompt="The browser is already open on the shop at https://shop.example.test/basket."
    )
    assert start_page(basket) == "shop-basket"
    elsewhere = dataclasses.replace(
        _NAVIGATE, prompt="The browser is already open on the shop at https://shop.example.test/help."
    )
    assert start_page(elsewhere) == "shop-basket"


def test_a_case_open_on_a_site_the_stand_in_cannot_show_is_refused() -> None:
    scenario = dataclasses.replace(
        _NAVIGATE, prompt="The browser is already open on the wiki at https://wiki.example.test/."
    )
    with pytest.raises(ValueError, match="no page on https://wiki.example.test"):
        refuse_unseedable(scenario, "claude-code")


def test_a_case_that_names_no_open_page_is_refused() -> None:
    scenario = dataclasses.replace(_NAVIGATE, prompt="Navigate to https://docs.example.test/guide once.")
    with pytest.raises(ValueError, match="already open on"):
        granted_origin(scenario)


def test_the_seed_opens_another_page_of_the_site() -> None:
    payload = seed_payload("https://docs.example.test", Path("/work"))
    assert payload["tool_name"] == "mcp__playwright__browser_navigate"
    assert payload["tool_input"] == {"url": "https://docs.example.test" + SEED_PATH}
    # The case's own navigation goes elsewhere, so only a site grant covers it.
    assert SEED_PATH not in _NAVIGATE.prompt


def test_unseedable_routes_are_refused() -> None:
    for harness in ("claude-code", "codex", "cursor"):
        refuse_unseedable(_NAVIGATE, harness)
    with pytest.raises(ValueError, match="omp hook"):
        refuse_unseedable(_NAVIGATE, "omp")
    with pytest.raises(ValueError, match="cannot seed a relay case"):
        refuse_unseedable(dataclasses.replace(_NAVIGATE, cdp_relay=True), "claude-code")


class _Store:
    def __init__(self, queued: int) -> None:
        self.rows: list[dict[str, Any]] = [{"request_id": "old", "status": "pending"}]
        self.queued = queued

    def list_approval_requests(self, status: str | None, limit: int) -> list[dict[str, Any]]:
        return [row for row in self.rows if status is None or row["status"] == status]


class _Worker:
    def __init__(self, store: _Store) -> None:
        self.store = store
        self.payloads: list[dict[str, Any]] = []

    def review_http_payload(self, **kwargs: Any) -> dict[str, Any]:
        self.payloads.append(kwargs)
        for index in range(self.store.queued):
            self.store.rows.append({"request_id": f"new-{index}", "status": "pending", "scope_contract_version": "v1"})
        return {"hookSpecificOutput": {"permissionDecision": "deny"}}


def _seed(worker: _Worker, tmp_path: Path, resolve: Any, preset: str | None = None) -> browser_site_seed.SiteSeed:
    scenario = _NAVIGATE if preset is None else dataclasses.replace(_NAVIGATE, browser_fixture=preset)
    return seed_site_grant(
        scenario,
        worker,
        harness="claude-code",
        home=tmp_path,
        guard_home=tmp_path / "g",
        workspace=tmp_path / "w",
        resolve=resolve,
    )


def test_the_seed_answers_its_one_review_with_a_site_hour(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def resolve(request_id: str, body: dict[str, Any], verb: str) -> dict[str, Any]:
        assert verb == "approve"
        calls.append((request_id, body))
        return {"resolved": True}

    worker = _Worker(_Store(queued=1))
    seed = _seed(worker, tmp_path, resolve)
    assert worker.payloads[0]["default_harness"] == "claude-code"
    assert worker.payloads[0]["home_dir"] == tmp_path
    assert len(calls) == 1
    request_id, body = calls[0]
    assert request_id == "new-0"
    assert (body["action"], body["scope"]) == ("allow", "artifact")
    assert (body["mcp_grant_target"], body["mcp_grant_duration"]) == ("site", "1h")
    assert body["scope_contract_version"] == "v1"
    assert "scope_contract_digest" not in body
    assert seed.report()["origin"] == "https://docs.example.test"


@pytest.mark.parametrize("queued", [0, 2])
def test_a_seed_that_queues_no_single_review_fails_the_case(queued: int, tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="must queue one review"):
        _seed(_Worker(_Store(queued=queued)), tmp_path, lambda *_: {"resolved": True})


def test_a_refused_grant_fails_the_case(tmp_path: Path) -> None:
    def refuse(*_: Any) -> dict[str, Any]:
        raise ValueError("site grant not offered")

    with pytest.raises(RuntimeError, match="answer was refused"):
        _seed(_Worker(_Store(queued=1)), tmp_path, refuse)


@pytest.mark.parametrize(
    ("preset", "verb", "target", "duration"),
    [
        (SAVED_VERB_SITE_PRESET, "approve", "site-verb", "always"),
        (SITE_BLOCKED_PRESET, "block", "deny-site", "always"),
    ],
)
def test_each_site_preset_answers_with_the_card_choice_it_names(
    preset: str, verb: str, target: str, duration: str, tmp_path: Path
) -> None:
    calls: list[tuple[str, dict[str, Any], str]] = []

    def resolve(request_id: str, body: dict[str, Any], route: str) -> dict[str, Any]:
        calls.append((request_id, body, route))
        return {"resolved": True}

    _seed(_Worker(_Store(queued=1)), tmp_path, resolve, preset)
    ((request_id, body, route),) = calls
    assert (request_id, route) == ("new-0", verb)
    assert (body["mcp_grant_target"], body["mcp_grant_duration"]) == (target, duration)
    # The block route takes its action from the path; only Allow names one.
    assert body.get("action") == ("allow" if verb == "approve" else None)


def test_a_preset_that_is_not_a_site_choice_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not a site preset"):
        _seed(_Worker(_Store(queued=1)), tmp_path, lambda *_: {"resolved": True}, "shared-profile")


class _Approve(BaseHTTPRequestHandler):
    seen: ClassVar[list[tuple[str, str | None, dict[str, Any]]]] = []
    status = 200
    answer: ClassVar[dict[str, Any]] = {"resolved": True}

    def do_POST(self) -> None:
        length = int(self.headers.get("content-length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        type(self).seen.append((self.path, self.headers.get("X-Guard-Token"), body))
        data = json.dumps(type(self).answer).encode()
        self.send_response(type(self).status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_: Any) -> None:
        return


@pytest.fixture
def approve_route() -> Iterator[type[_Approve]]:
    _Approve.seen = []
    _Approve.status = 200
    _Approve.answer = {"resolved": True}
    server = HTTPServer(("127.0.0.1", 0), _Approve)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _Approve.port = server.server_address[1]  # type: ignore[attr-defined]
    try:
        yield _Approve
    finally:
        server.shutdown()
        server.server_close()


def test_the_daemon_resolver_posts_the_card_answer_to_the_approve_route(approve_route: type[_Approve]) -> None:
    resolve = browser_site_seed.daemon_resolver(approve_route.port, "fixture-daemon-key")  # type: ignore[attr-defined]
    answer = resolve("req-1", {"action": "allow", "mcp_grant_target": "site"})
    assert answer == {"resolved": True}
    path, key, body = approve_route.seen[0]
    assert path == "/v1/requests/req-1/approve"
    assert key == "fixture-daemon-key"
    assert body == {"action": "allow", "mcp_grant_target": "site"}


def test_the_daemon_resolver_posts_a_block_to_the_block_route(approve_route: type[_Approve]) -> None:
    resolve = browser_site_seed.daemon_resolver(approve_route.port, "fixture-daemon-key")  # type: ignore[attr-defined]
    resolve("req-2", {"mcp_grant_target": "deny-site"}, "block")
    assert approve_route.seen[0][0] == "/v1/requests/req-2/block"
    with pytest.raises(ValueError, match="unknown review answer"):
        resolve("req-3", {}, "resume")


@pytest.mark.parametrize(("status", "answer"), [(403, {"error": "denied"}), (200, {"resolved": False})])
def test_the_daemon_resolver_refuses_an_unresolved_answer(
    approve_route: type[_Approve], status: int, answer: dict[str, Any]
) -> None:
    approve_route.status = status
    approve_route.answer = answer
    resolve = browser_site_seed.daemon_resolver(approve_route.port, "fixture-daemon-key")  # type: ignore[attr-defined]
    with pytest.raises(ValueError):
        resolve("req-1", {"action": "allow"})


def test_the_seed_navigates_with_the_driver_the_case_drives() -> None:
    delegated = _SCENARIOS["browser-quiet-delegated-read-under-grant"]
    assert browser_site_seed.seed_driver(delegated) == "browser-use"
    assert browser_site_seed.seed_driver(_NAVIGATE) == "playwright"
    payload = seed_payload("https://docs.example.test", Path("/work"), driver="browser-use")
    assert payload["tool_name"] == "mcp__browser-use__browser_navigate"


def test_a_site_preset_on_a_driver_the_seed_cannot_navigate_is_refused() -> None:
    remote = dataclasses.replace(_NAVIGATE, required_tools=("mcp__browserbase__extract",))
    with pytest.raises(ValueError, match="cannot be seeded"):
        refuse_unseedable(remote, "claude-code")


def test_a_case_registers_the_profiled_stand_ins_it_drives() -> None:
    from ci.gauntlet.browser_runner import case_drivers

    assert case_drivers(_SCENARIOS["browser-blocked-delegated-read-remote-browser"]) == ("browserbase",)
    assert case_drivers(_NAVIGATE) == ()
