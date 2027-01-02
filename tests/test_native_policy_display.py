"""Native policy reports bind one passive result to the exact supplied facts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from codex_plugin_scanner.guard import native_policy_display as display


def historical():
    return json.loads(Path(__file__).with_name("policy-passive-display-historical.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("corruption", [None, "digest", "operation", "schema", "extra", "result", "absent"])
def test_passive_display_bound_result(monkeypatch, corruption):
    expected = historical()[0]["expected"]
    calls = []

    def native(feature, command, wire, **options):
        assert feature == display._FEATURE and command == "policy-passive-display"
        assert options["allow_bundled_helper"] and options["reject_duplicate_reply_keys"]
        request = json.loads(wire)
        calls.append(request["operation"])
        reply = {
            "schema": display._SCHEMA,
            "operation": request["operation"],
            "request_sha256": hashlib.sha256(wire.encode("utf-8")).hexdigest(),
            "result": expected,
        }
        if corruption == "absent":
            return None
        if corruption == "digest":
            reply["request_sha256"] = "0" * 64
        elif corruption == "operation":
            reply["operation"] = "receipt"
        elif corruption == "schema":
            reply["schema"] = "unexpected"
        elif corruption == "extra":
            reply["extra"] = "unexpected"
        elif corruption == "result":
            reply["result"] = []
        return reply

    monkeypatch.setattr(display, "runtime_answer", native)
    row = historical()[0]
    facts = {"local": row["local"], "delivery": row["delivery"]}
    if corruption is None:
        assert display.project_display("report", facts) == expected
    else:
        with pytest.raises(display.NativePolicyDisplayError):
            display.project_display("report", facts)
    assert calls == ["report"]


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.parametrize("index", range(6))
def test_native_passive_reports_match_historical_projection(index):
    from codex_plugin_scanner.guard import policy_delivery_status as status

    row = historical()[index]
    local, delivery = status._frame_local(row["local"]), status._frame_delivery(row["delivery"])
    assert display.project_display("report", {"local": local, "delivery": delivery}) == row["expected"]
    expected = row["expected"]["payload"]
    assert display.project_display("local", local) == {
        key: value for key, value in expected.items() if key != "delivery"
    }
    assert display.project_display("delivery", delivery) == expected["delivery"]
    assert display.project_display("render", expected) == {"text": row["expected"]["text"]}


@pytest.mark.parametrize("operation", ["local", "delivery", "render", "offline"])
def test_status_helpers_convert_native_refusal(monkeypatch, operation):
    from typing import cast

    from codex_plugin_scanner.guard import policy_delivery_status as status
    from codex_plugin_scanner.guard.store import GuardStore

    store = cast(GuardStore, object())
    calls = []
    monkeypatch.setattr(status, "display_available", lambda: True)
    monkeypatch.setattr(status, "_local_facts", lambda _store: historical()[0]["local"])
    monkeypatch.setattr(status, "_read_delivery", lambda _store: {"reason": "unavailable"})

    def refuse(kind, _facts):
        calls.append(kind)
        raise display.NativePolicyDisplayError("fixture")

    monkeypatch.setattr(status, "project_display", refuse)
    with pytest.raises(status.PolicyStatusUnavailableError):
        if operation == "local":
            status.local_policy_status(store)
        elif operation == "delivery":
            status.fetch_policy_delivery(store)
        elif operation == "render":
            status.format_policy_status({})
        else:
            status.policy_status_payload(store, offline=True)
    assert calls == ["local" if operation == "offline" else operation]


def test_offline_status_refuses_before_reading_store_without_display(monkeypatch):
    from typing import cast

    from codex_plugin_scanner.guard import policy_delivery_status as status
    from codex_plugin_scanner.guard.store import GuardStore

    monkeypatch.setattr(status, "display_available", lambda: False)
    monkeypatch.setattr(status, "_local_facts", lambda _store: pytest.fail("must not read store"))
    monkeypatch.setattr(status, "_read_delivery", lambda _store: pytest.fail("must not read Cloud"))
    with pytest.raises(status.PolicyStatusUnavailableError):
        status.policy_status_payload(cast(GuardStore, object()), offline=True)
