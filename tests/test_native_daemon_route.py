"""Daemon route, origin and session policy is answered by the native runtime.

The vectors were recorded from the retired Python handler methods (see
``scripts/record_daemon_route_vectors.py``) and are shared with the Rust crate,
so a divergence here means the resident or the transport changed behaviour.
"""

from __future__ import annotations

import dataclasses
import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_daemon_route as route_transport
from codex_plugin_scanner.guard import native_resident_decision as shared
from codex_plugin_scanner.guard.approval_scope_support import APPROVAL_SCOPE_CONTRACT_VERSION_PREFIX

from . import native_daemon_route_scenarios as route

pytestmark = pytest.mark.native_route_unpinned

_DOCUMENT = json.loads(
    (
        Path(__file__).parent.parent
        / "rust"
        / "crates"
        / "guard-runtime"
        / "tests"
        / "fixtures"
        / "daemon_route_vectors.json"
    ).read_text(encoding="utf-8")
)
_VECTORS = _DOCUMENT["vectors"]
_FAR_FUTURE = 1e18


def _by_kind(kind: str) -> list[dict[str, object]]:
    return [vector for vector in _VECTORS if vector["query"]["kind"] == kind]


def test_vectors_were_recorded_from_the_base_commit_and_cover_every_kind() -> None:
    assert len(_VECTORS) > 1500
    assert len(_DOCUMENT["base_commit"]) == 40
    for kind in ("route", "origin", "strict_loopback", "session_authorize", "resolve_request"):
        assert len(_by_kind(kind)) >= 20, kind
    expected_allowed = {vector["expected"]["allowed"] for vector in _by_kind("session_authorize")}
    assert expected_allowed == {True, False}


def test_the_version_a_connect_link_names_reaches_the_native_session_check(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake_decide(query: dict[str, object], *_args: object, **_kwargs: object) -> dict[str, object]:
        seen.update(query)
        return {"allowed": False, "consume_nonce": None}

    monkeypatch.setattr(route, "_decide", fake_decide)
    target = {"driver": "browser.playwright-mcp", "harness": "codex"}
    route.native_session_authorize(
        method="POST",
        path="/v1/browser/drivers/connect",
        claims={"version": 1, "surface": "approval-center", "driver_version": "99.0.0", **target},
        payload={"version": "99.0.0", **target},
        header_nonce=None,
        request_origin=None,
    )

    claims, payload = seen["claims"], seen["payload"]
    assert isinstance(claims, dict) and isinstance(payload, dict)
    # The session's own format version is not the driver version.
    assert claims["driver_version"] == "99.0.0"
    assert "version" not in claims
    assert payload["version"] == "99.0.0"


def test_route_facts_match_recorded_vectors(native_approval_reuse_runtime: Path) -> None:
    mismatches = []
    for vector in _by_kind("route"):
        raw = vector["raw"]
        facts = route.native_route_facts(raw["method"], raw["path"], guard_home=native_approval_reuse_runtime)
        answer = {
            "requires_header_token": facts.requires_header_token,
            "session_path": facts.session_path,
            "route_class": facts.route_class,
        }
        if answer != vector["expected"]:
            mismatches.append(vector["name"])
    assert mismatches == []


def test_resolve_request_matches_recorded_vectors(native_approval_reuse_runtime: Path) -> None:
    mismatches = []
    for vector in _by_kind("resolve_request"):
        raw = vector["raw"]
        outcome = route.native_resolve_request(raw["path"], raw["payload"], guard_home=native_approval_reuse_runtime)
        answer = {
            "outcome": outcome.outcome,
            "request_id": outcome.request_id,
            "action": outcome.action,
            "scope": outcome.scope,
            "scope_contract_version": outcome.scope_contract_version,
            "scope_contract_digest": outcome.scope_contract_digest,
        }
        if answer != vector["expected"]:
            mismatches.append(vector["name"])
    assert mismatches == []


def test_route_constants_stay_in_step_with_the_resident_tables(native_approval_reuse_runtime: Path) -> None:
    for name in ("connect", "repair", "disconnect", "status", "test"):
        facts = route.native_route_facts("POST", f"/v1/apps/{name}", guard_home=native_approval_reuse_runtime)
        assert facts.requires_header_token, name
        assert facts.session_path, name
    version = f"{APPROVAL_SCOPE_CONTRACT_VERSION_PREFIX}7"
    payload = {"action": "allow", "scope": "artifact", "scope_contract_version": version}
    resolved = route.native_resolve_request(
        "/v1/requests/r1/approve", payload, guard_home=native_approval_reuse_runtime
    )
    assert resolved.outcome == "resolved"
    assert resolved.scope_contract_version == version
    bare = {**payload, "scope_contract_version": APPROVAL_SCOPE_CONTRACT_VERSION_PREFIX}
    invalid = route.native_resolve_request("/v1/requests/r1/approve", bare, guard_home=native_approval_reuse_runtime)
    assert invalid.outcome == "invalid_scope_contract_version"


# --- transport failure paths: no authoritative answer means deny ----------------------------


def _good(request: dict[str, object], body: dict[str, object], **overrides: object) -> dict[str, object]:
    reply: dict[str, object] = {
        "schema": "guard-daemon-route-result.v1",
        "request_id": request["request_id"],
        "request_sha256": "sha256:" + shared._canonical_request_sha256(request),
        "status": "ok",
        "code": "ok",
        "payload": body,
    }
    reply.update(overrides)
    return reply


def _resident(monkeypatch: pytest.MonkeyPatch, reply) -> None:
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=object(),
        capabilities=SimpleNamespace(features={"resident-protocol-v2", route.DAEMON_ROUTE_FEATURE}),
    )
    monkeypatch.setattr(shared, "native_runtime_status", lambda: status)
    monkeypatch.setattr(shared, "_resolve_digest_home", lambda _home: Path("/tmp/daemon-route-home"))
    monkeypatch.setattr(shared, "ensure_resident_prerequisite", lambda _home: True)
    monkeypatch.setattr(shared, "record_resident", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(route_transport, "_resident_request", lambda *, request, **_kwargs: reply(request))


_ROUTE_PAYLOAD = {"kind": "route", "requires_header_token": True, "session_path": False, "route_class": "none"}


def test_bound_answer_is_returned(monkeypatch: pytest.MonkeyPatch) -> None:
    _resident(monkeypatch, lambda request: _good(request, dict(_ROUTE_PAYLOAD)))
    facts = route.native_route_facts("POST", "/v1/hooks/codex/pre")
    assert facts == route.RouteFacts(True, False, "none")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda request: None,
        lambda request: _good(request, dict(_ROUTE_PAYLOAD), request_id="someone-else"),
        lambda request: _good(request, dict(_ROUTE_PAYLOAD), request_sha256="sha256:" + "0" * 64),
        lambda request: _good(request, dict(_ROUTE_PAYLOAD), schema="guard-daemon-route-result.v0"),
        lambda request: _good(request, dict(_ROUTE_PAYLOAD), status="denied"),
        lambda request: _good(request, dict(_ROUTE_PAYLOAD), code="other"),
        lambda request: _good(request, {**_ROUTE_PAYLOAD, "kind": "origin"}),
        lambda request: _good(request, {**_ROUTE_PAYLOAD, "extra": 1}),
        lambda request: _good(request, {**_ROUTE_PAYLOAD, "requires_header_token": 1}),
        lambda request: _good(request, {**_ROUTE_PAYLOAD, "route_class": "admin"}),
        lambda request: _good(request, {k: v for k, v in _ROUTE_PAYLOAD.items() if k != "session_path"}),
        lambda request: _good(request, dict(_ROUTE_PAYLOAD), payload=None),
        lambda request: _good(request, dict(_ROUTE_PAYLOAD), status="error", code="native_daemon_route_too_large"),
    ],
)
def test_unbound_or_malformed_answers_raise(monkeypatch: pytest.MonkeyPatch, mutate) -> None:
    _resident(monkeypatch, mutate)
    with pytest.raises(route.NativeDaemonRouteError):
        route.native_route_facts("POST", "/v1/runtime")


@pytest.mark.parametrize("answer", [[], "ok", 7, True, [{"schema": "guard-daemon-route-result.v1"}]])
def test_non_object_answer_is_recorded_as_unbound_and_fails_closed(monkeypatch: pytest.MonkeyPatch, answer) -> None:
    _resident(monkeypatch, lambda request: answer)
    recorded: list[tuple[bool, str]] = []
    monkeypatch.setattr(
        shared, "record_resident", lambda _home, *, success, reason="", status=None: recorded.append((success, reason))
    )
    with pytest.raises(route.NativeDaemonRouteError) as caught:
        route.native_route_facts("POST", "/v1/runtime")
    assert caught.value.code == "native_daemon_route_unavailable"
    assert recorded == [(False, "native_daemon_route_unbound")]


def test_concurrent_asks_are_bounded_and_every_caller_is_answered(monkeypatch: pytest.MonkeyPatch) -> None:
    lock = threading.Lock()
    state = {"inflight": 0, "peak": 0}

    def answer(request: dict[str, object]) -> dict[str, object]:
        with lock:
            state["inflight"] += 1
            state["peak"] = max(state["peak"], state["inflight"])
        threading.Event().wait(0.02)
        with lock:
            state["inflight"] -= 1
        return _good(request, dict(_ROUTE_PAYLOAD))

    _resident(monkeypatch, answer)
    results: list[route.RouteFacts] = []
    threads = [
        threading.Thread(target=lambda: results.append(route.native_route_facts("POST", "/v1/runtime")))
        for _ in range(12)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert len(results) == 12
    assert 1 <= state["peak"] <= route_transport._MAX_CONCURRENT_ASKS


def test_waiting_for_an_ask_slot_past_the_deadline_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    _resident(monkeypatch, lambda request: pytest.fail("resident must not be asked"))
    monkeypatch.setattr(route_transport, "_ASK_SLOTS", threading.BoundedSemaphore(0))
    monkeypatch.setattr(
        route_transport, "_OPERATION", dataclasses.replace(route_transport._OPERATION, timeout_seconds=0.05)
    )
    with pytest.raises(route.NativeDaemonRouteError) as caught:
        route.native_route_facts("POST", "/v1/runtime")
    assert caught.value.code == "native_daemon_route_unavailable"


def test_dedicated_ask_slots_do_not_use_the_shared_route_slots(monkeypatch: pytest.MonkeyPatch) -> None:
    _resident(monkeypatch, lambda request: pytest.fail("resident must not be asked"))
    monkeypatch.setattr(
        route_transport, "_OPERATION", dataclasses.replace(route_transport._OPERATION, timeout_seconds=0.05)
    )
    exact_slots = threading.BoundedSemaphore(1)
    # A dedicated pool exhausted by long asks must not block a route ask, and vice versa.
    assert exact_slots.acquire(blocking=False)
    seen: list[object] = []

    def request(**kwargs: object) -> dict[str, object] | None:
        seen.append(kwargs)
        return None

    with pytest.raises(route.NativeDaemonRouteError):
        route._decide({"kind": "x"}, None, {}, slots=exact_slots)
    assert seen == []
    assert route_transport._ASK_SLOTS.acquire(blocking=False)
    route_transport._ASK_SLOTS.release()


def test_slot_wait_and_resident_ask_share_one_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    budget = 0.6
    seen: list[float] = []

    class SlowSlots:
        def acquire(self, timeout: float) -> bool:
            time.sleep(0.2)
            return True

        def release(self) -> None:
            return None

    def transport(*, request: dict[str, object], timeout_seconds: float, **_kwargs: object) -> dict[str, object]:
        seen.append(timeout_seconds)
        return _good(request, dict(_ROUTE_PAYLOAD))

    _resident(monkeypatch, lambda request: None)
    monkeypatch.setattr(route_transport, "_resident_request", transport)
    monkeypatch.setattr(route_transport, "_ASK_SLOTS", SlowSlots())
    monkeypatch.setattr(
        route_transport, "_OPERATION", dataclasses.replace(route_transport._OPERATION, timeout_seconds=budget)
    )
    route.native_route_facts("POST", "/v1/runtime")
    assert len(seen) == 1
    assert 0 < seen[0] <= budget - 0.2 + 0.05


def test_an_ask_whose_slot_wait_spent_the_budget_is_not_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    class SlowSlots:
        def acquire(self, timeout: float) -> bool:
            time.sleep(0.1)
            return True

        def release(self) -> None:
            return None

    _resident(monkeypatch, lambda request: pytest.fail("resident must not be asked"))
    monkeypatch.setattr(route_transport, "_ASK_SLOTS", SlowSlots())
    monkeypatch.setattr(
        route_transport, "_OPERATION", dataclasses.replace(route_transport._OPERATION, timeout_seconds=0.05)
    )
    with pytest.raises(route.NativeDaemonRouteError) as caught:
        route.native_route_facts("POST", "/v1/runtime")
    assert caught.value.code == "native_daemon_route_unavailable"


def test_unavailable_resident_raises_without_a_request(monkeypatch: pytest.MonkeyPatch) -> None:
    _resident(monkeypatch, lambda request: pytest.fail("resident must not be asked"))
    monkeypatch.setattr(shared, "ensure_resident_prerequisite", lambda _home: False)
    with pytest.raises(route.NativeDaemonRouteError) as caught:
        route.native_route_facts("POST", "/v1/runtime")
    assert caught.value.code == "native_daemon_route_unavailable"


_ORIGIN_PAYLOAD = {"kind": "origin", "allowed": True, "hosted_origin": False}


def test_verdicts_are_never_reused_after_the_resident_becomes_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(request: dict[str, object]) -> dict[str, object]:
        kind = request["query"]["kind"]  # type: ignore[index]
        return _good(request, dict(_ROUTE_PAYLOAD if kind == "route" else _ORIGIN_PAYLOAD))

    _resident(monkeypatch, answer)
    assert route.native_route_facts("POST", "/v1/runtime") == route.RouteFacts(True, False, "none")
    assert route.native_origin_decision("http://127.0.0.1:4781", "/v1/runtime").allowed is True
    # Identical repeat calls still reach the resident, so losing it must fail them closed.
    monkeypatch.setattr(shared, "ensure_resident_prerequisite", lambda _home: False)
    with pytest.raises(route.NativeDaemonRouteError):
        route.native_route_facts("POST", "/v1/runtime")
    with pytest.raises(route.NativeDaemonRouteError):
        route.native_origin_decision("http://127.0.0.1:4781", "/v1/runtime")


def test_native_off_after_a_native_answer_fails_closed(
    monkeypatch: pytest.MonkeyPatch, native_approval_reuse_runtime: Path
) -> None:
    home = native_approval_reuse_runtime
    assert route.native_route_facts("POST", "/v1/hooks/codex/pre", guard_home=home).requires_header_token
    assert route.native_origin_decision("https://hol.org", "/v1/runtime", guard_home=home) is not None
    monkeypatch.setenv("HOL_GUARD_NATIVE", "off")
    with pytest.raises(route.NativeDaemonRouteError):
        route.native_route_facts("POST", "/v1/hooks/codex/pre", guard_home=home)
    with pytest.raises(route.NativeDaemonRouteError):
        route.native_origin_decision("https://hol.org", "/v1/runtime", guard_home=home)


def test_resolve_replies_with_an_unknown_outcome_are_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "kind": "resolve_request",
        "outcome": "approved_without_scope",
        "request_id": None,
        "action": None,
        "scope": None,
        "scope_contract_version": None,
        "scope_contract_digest": None,
    }
    _resident(monkeypatch, lambda request: _good(request, payload))
    with pytest.raises(route.NativeDaemonRouteError):
        route.native_resolve_request("/v1/requests/r1/approve", {})


def _failing(*_args: object, **_kwargs: object) -> None:
    raise route.NativeDaemonRouteError("native_daemon_route_unavailable")


@pytest.mark.parametrize("spent_seconds", [0.5, 1.0])
def test_selected_runtime_freshness_spends_the_request_budget(
    monkeypatch: pytest.MonkeyPatch, spent_seconds: float
) -> None:
    selected = SimpleNamespace(
        available=True,
        compatible=True,
        identity=object(),
        capabilities=SimpleNamespace(features={"resident-protocol-v2", route.DAEMON_ROUTE_FEATURE}),
    )
    budget = 1.0
    clock = [10.0]
    monkeypatch.setattr(route_transport, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(
        route_transport, "_OPERATION", dataclasses.replace(route_transport._OPERATION, timeout_seconds=budget)
    )

    def freshness_check(status: object) -> bool:
        assert status is selected
        clock[0] += spent_seconds / 2
        return True

    _resident(monkeypatch, lambda request: _good(request, dict(_ROUTE_PAYLOAD)))
    monkeypatch.setattr(shared, "native_runtime_status", lambda: pytest.fail("selected runtime must not be replaced"))
    monkeypatch.setattr(route_transport, "_status_binary_unchanged", freshness_check)
    monkeypatch.setattr(route_transport, "_scoped_manifest_still_valid", freshness_check)
    observed: list[float] = []

    def transport(*, request: dict[str, object], timeout_seconds: float, **kwargs: object) -> dict[str, object]:
        assert kwargs["status"] is selected
        observed.append(timeout_seconds)
        return _good(request, dict(_ROUTE_PAYLOAD))

    monkeypatch.setattr(route_transport, "_resident_request", transport)

    def decide() -> dict[str, object]:
        return route_transport._decide(
            {"kind": "route"},
            None,
            {"requires_header_token": bool, "session_path": bool, "route_class": str},
            selected_status=selected,
        )

    remaining = budget - spent_seconds
    if remaining <= 0:
        with pytest.raises(route.NativeDaemonRouteError) as caught:
            decide()
        assert caught.value.code == "native_daemon_route_unavailable"
        assert observed == []
    else:
        assert decide() == _ROUTE_PAYLOAD
        assert observed == pytest.approx([remaining])
