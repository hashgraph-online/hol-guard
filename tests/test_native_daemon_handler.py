"""Daemon handler request validation is answered by the native runtime.

The vectors were recorded from the retired Python handler methods (see
``scripts/record_daemon_handler_vectors.py``) and are shared with the Rust
crate, so a divergence here means the resident or the transport changed
behaviour.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_daemon_handler as handler_transport
from codex_plugin_scanner.guard.native_daemon_handler import NativeDaemonHandlerError
from tests import native_daemon_handler_scenarios as scenarios

pytestmark = pytest.mark.native_route_unpinned

_DOCUMENT = json.loads(
    (
        Path(__file__).parent.parent
        / "rust"
        / "crates"
        / "guard-runtime"
        / "tests"
        / "fixtures"
        / "daemon_handler_vectors.json"
    ).read_text(encoding="utf-8")
)
_VECTORS = _DOCUMENT["vectors"]


def _ask(vector: dict[str, object], guard_home: Path) -> handler_transport.HandlerDecision:
    kind, raw = vector["query"]["kind"], vector["raw"]
    if kind in ("policy_upsert", "policy_clear", "requests_clear", "bulk_allow"):
        return handler_transport.native_body_handler(kind, raw, guard_home=guard_home)
    if kind == "requests_list":
        return scenarios.native_requests_list(raw["query"], guard_home=guard_home)
    if kind == "events_cursor":
        return scenarios.native_events_cursor(raw["query"], guard_home=guard_home)
    return handler_transport.native_harness_action(raw["action"], raw["payload"], guard_home=guard_home)


def test_vectors_were_recorded_from_the_base_commit_and_cover_every_kind() -> None:
    assert len(_VECTORS) > 1000
    assert len(_DOCUMENT["base_commit"]) == 40
    kinds = {vector["query"]["kind"] for vector in _VECTORS}
    assert kinds == {
        "policy_upsert",
        "policy_clear",
        "requests_clear",
        "bulk_allow",
        "requests_list",
        "harness_action",
        "events_cursor",
    }


def test_decisions_match_recorded_vectors(native_approval_reuse_runtime: Path) -> None:
    mismatches = []
    for vector in _VECTORS:
        expected = vector["expected"]
        decision = _ask(vector, native_approval_reuse_runtime)
        if (
            (decision.outcome, decision.status) != (expected["outcome"], expected["status"])
            or (decision.rejected and decision.body != expected["body"])
            or (not decision.rejected and decision.fields != expected["fields"])
        ):
            mismatches.append(vector["name"])
    assert mismatches == []


def test_transport_sends_recorded_queries(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class CapturedError(Exception):
        pass

    def capture(query: dict[str, object], *_args: object, **_kwargs: object) -> None:
        raise CapturedError(query)

    monkeypatch.setattr(handler_transport, "_decide", capture)
    for vector in _VECTORS:
        with pytest.raises(CapturedError) as captured:
            _ask(vector, tmp_path)
        assert captured.value.args[0] == vector["query"], vector["name"]


def test_retired_scenarios_are_not_shipped() -> None:
    for name in (
        "native_requests_list",
        "native_events_cursor",
        "native_headless_action_error",
        "native_headless_cursor_surface_error",
        "native_headless_action_state",
        "native_detection_app_statuses",
    ):
        assert not hasattr(handler_transport, name)
        assert name not in handler_transport.__all__


def test_unusable_replies_raise_instead_of_deciding(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise NativeDaemonHandlerError("native_daemon_handler_unavailable")

    monkeypatch.setattr(handler_transport, "_decide", refuse)
    with pytest.raises(NativeDaemonHandlerError):
        scenarios.native_requests_list("limit=5", guard_home=tmp_path)


@pytest.mark.parametrize(
    ("kind", "fields"),
    [
        ("requests_clear", {"status": "pending"}),
        ("requests_clear", {"status": "pending", "harness": None, "extra": 1}),
        ("requests_clear", {"status": 3, "harness": None}),
        ("bulk_allow", {"request_ids": "abc"}),
        ("bulk_allow", {"request_ids": [1]}),
        (
            "requests_list",
            {"limit": True, "status": None, "include_totals": True, "cursor": None, "harness": None, "search": None},
        ),
        ("harness_action", {"dry_run": "yes"}),
        ("events_cursor", {}),
        ("events_cursor", {"cursor": 1.5}),
        ("unknown_kind", {"cursor": 1}),
    ],
)
def test_bound_replies_with_unusable_fields_raise(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, kind: str, fields: dict[str, object]
) -> None:
    def answer(query, guard_home, shape, validate, **_kwargs):  # type: ignore[no-untyped-def]
        validate({"kind": kind, "outcome": "proceed", "status": 200, "body": {}, "fields": fields})
        raise AssertionError("an unusable reply was accepted")

    monkeypatch.setattr(handler_transport, "_decide", answer)
    with pytest.raises(NativeDaemonHandlerError):
        scenarios.native_events_cursor("cursor=1", guard_home=tmp_path)


def test_a_body_near_the_daemon_limit_reaches_the_resident(native_approval_reuse_runtime: Path) -> None:
    reason = "\U0001f600" * 250_000  # a 1,000,000-byte body that escapes to 3 MB
    decision = handler_transport.native_body_handler(
        "policy_upsert",
        {"harness": "codex", "scope": "artifact", "action": "allow", "artifact_id": "a", "reason": reason},
        guard_home=native_approval_reuse_runtime,
    )
    assert decision.outcome == "proceed"
    assert decision.fields["reason"] == reason


def test_a_bulk_list_beyond_the_resident_bound_is_rejected_not_unavailable(native_approval_reuse_runtime: Path) -> None:
    decision = handler_transport.native_body_handler(
        "bulk_allow",
        {"request_ids": [f"id-{index}" for index in range(4_097)]},
        guard_home=native_approval_reuse_runtime,
    )
    assert (decision.outcome, decision.status) == ("reject", 400)
    assert decision.body["error"] == "too_many_request_ids"
    allowed = handler_transport.native_body_handler(
        "bulk_allow",
        {"request_ids": [f"id-{index}" for index in range(4_096)]},
        guard_home=native_approval_reuse_runtime,
    )
    assert allowed.outcome == "proceed"
    assert len(allowed.fields["request_ids"]) == 4_096
