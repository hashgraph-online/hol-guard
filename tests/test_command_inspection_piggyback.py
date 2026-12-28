"""The optional inspection display uses the existing response, never its own call."""

from __future__ import annotations

import io
import json
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.cli import command_inspection_client as client
from codex_plugin_scanner.guard.cli import extension_builder_cloud as pack
from codex_plugin_scanner.guard.cli import render_command_inspection as legacy
from codex_plugin_scanner.guard.cli import render_command_inspection_plan as presentation_plan
from codex_plugin_scanner.guard.cli.inspection_presentation_wire import (
    DISPLAY_FEATURE,
    DISPLAY_OFFER_FIELD,
    DISPLAY_PLAN_FIELD,
    InspectionPresentation,
)

_BODY = {
    "status": "review",
    "minimum_action": "block",
    "command": "PRIVATE_SYNTHETIC_COMMAND",
    "classification": {"reason": "PRIVATE_SYNTHETIC_REASON"},
    "rules": [{"rule_id": "PRIVATE_SYNTHETIC_RULE"}],
}
_PLAN = {
    "result_label": "status",
    "action_label": "unmatched",
    "border": "yellow",
    "summary": ["result", "action", "minimum", "rule", "policy"],
    "plain": ["result", "command", "action", "minimum", "rule", "reason", "policy"],
    "panels": ["summary", "command", "reason"],
    "reach": [],
}


def forbidden(*_args, **_kwargs):
    pytest.fail("unexpected extra request or launch")


def _body_plan(nonce, payload):
    value = presentation_plan.slots(payload)
    return json.dumps({**presentation_plan.request(value, nonce), "plan": _PLAN})


@pytest.mark.parametrize("as_json,offered", [(False, True), (True, False)])
def test_inspection_piggybacks_only_on_existing_human_request(tmp_path, as_json, offered):
    sent = []

    class Peer:
        def inspect_command(self, request, timeout=None):
            sent.append(request)
            response = dict(_BODY)
            if not offered:
                response[DISPLAY_PLAN_FIELD] = {"private": "UNSOLICITED"}
                response[DISPLAY_OFFER_FIELD] = "UNSOLICITED"
            if offered:
                opt = json.loads(request[DISPLAY_OFFER_FIELD])
                assert set(opt) == {"schema", "mode", "nonce"}
                assert opt["mode"] == "test"
                assert "PRIVATE" not in request[DISPLAY_OFFER_FIELD]
                response[DISPLAY_PLAN_FIELD] = _body_plan(opt["nonce"], {**response, "mode": "test"})
            return response

    payload, attached = client.inspect_for_output(
        _BODY["command"],
        mode="test",
        as_json=as_json,
        guard_home=tmp_path,
        workspace=tmp_path,
        home=tmp_path,
        client_for=lambda _: Peer(),
        ensure_daemon=forbidden,
    )
    client.complete_inspection_output(payload, "test", _BODY["command"], attached)
    assert len(sent) == 1
    assert (DISPLAY_OFFER_FIELD in sent[0]) is offered
    assert DISPLAY_PLAN_FIELD not in payload
    assert payload == {**_BODY, "mode": "test"}
    if attached is not None:
        nonce, raw, deadline = attached.attachment()
        assert presentation_plan.decode_plan(presentation_plan.slots(payload), nonce, raw) is not None
        assert presentation_plan.plain_text_or_legacy(payload, nonce, raw, deadline) == (
            legacy.plain_text_command_inspection(payload)
        )
    else:
        assert as_json


@pytest.mark.parametrize("elapsed,expected_plan", [(4.5, True), (5.0, False)])
def test_display_budget_starts_after_client_setup(monkeypatch, tmp_path, elapsed, expected_plan):
    from codex_plugin_scanner.guard.cli import inspection_presentation_wire as wire

    now = [100.0]
    calls = []
    monkeypatch.setattr(wire.time, "monotonic", lambda: now[0])

    class Peer:
        def inspect_command(self, request, timeout=None):
            calls.append(("inspect", timeout))
            offer = json.loads(request[DISPLAY_OFFER_FIELD])
            now[0] += elapsed
            return {
                **_BODY,
                DISPLAY_PLAN_FIELD: _body_plan(offer["nonce"], {**_BODY, "mode": "test"}),
            }

    def setup(_home):
        calls.append(("setup", None))
        now[0] += 60.0
        return Peer()

    payload, attached = client.inspect_for_output(
        _BODY["command"],
        mode="test",
        as_json=False,
        guard_home=tmp_path,
        workspace=tmp_path,
        home=tmp_path,
        client_for=setup,
        ensure_daemon=forbidden,
    )
    client.complete_inspection_output(payload, "test", _BODY["command"], attached)
    assert calls == [("setup", None), ("inspect", None)]
    assert payload == {**_BODY, "mode": "test"}
    assert attached is not None
    private = attached.attachment()
    assert (private is not None) is expected_plan
    if private is not None:
        nonce, raw, deadline = private
        assert deadline == 165.0
        assert presentation_plan.decode_plan(presentation_plan.slots(payload), nonce, raw) is not None
        now[0] = deadline
        assert attached.attachment() is None


def test_prior_daemon_missing_plan_keeps_exact_payload_no_retry(tmp_path):
    sent = []

    class OldPeer:
        def inspect_command(self, request, timeout=None):
            sent.append(request)
            return dict(_BODY)

    payload, attached = client.inspect_for_output(
        _BODY["command"],
        mode="test",
        as_json=False,
        guard_home=tmp_path,
        workspace=tmp_path,
        home=tmp_path,
        client_for=lambda _: OldPeer(),
        ensure_daemon=forbidden,
    )
    client.complete_inspection_output(payload, "test", _BODY["command"], attached)
    assert len(sent) == 1
    assert attached is not None and attached.attachment() is None
    assert payload == {**_BODY, "mode": "test"}


def test_explain_uses_same_reach_result_and_finite_pre_reach_facts(monkeypatch):
    payload = {**_BODY, "mode": "explain"}
    attachment = InspectionPresentation("explain")
    old_offer = attachment.inspect_offer({}, 5.0)
    old_nonce = json.loads(old_offer[DISPLAY_OFFER_FIELD])["nonce"]
    calls = []
    reach = {
        "status": "ok",
        "mode": "enforced",
        "classes": [{"class": "synthetic", "tier": "held"}],
        "programs": [{"program": "PRIVATE_NAME", "per_request": True}],
        "per_request": True,
    }

    def existing_pack(request, **_kwargs):
        calls.append(request)
        opt = json.loads(request[DISPLAY_OFFER_FIELD])
        assert opt["nonce"] != old_nonce and "PRIVATE" not in request[DISPLAY_OFFER_FIELD]
        assert opt["facts"]["reach"] == "absent" and opt["facts"]["explain"] is True
        result = {**payload, "effect_reach": reach}
        value = presentation_plan.slots(result)
        plan = {
            **_PLAN,
            "plain": [*_PLAN["plain"], "reach"],
            "panels": [*_PLAN["panels"], "reach", "trace"],
            "reach": ["classes", "unmodeled_named"],
        }
        raw = json.dumps({**presentation_plan.request(value, opt["nonce"]), "plan": plan})
        reply = {"ok": True, **reach, DISPLAY_PLAN_FIELD: raw}
        assert _kwargs["presentation"] is attachment
        attachment.take(reply)
        return reply

    monkeypatch.setattr(pack, "native_pack_request", existing_pack)
    client.complete_inspection_output(payload, "explain", _BODY["command"], attachment)
    assert len(calls) == 1 and calls[0]["command"] == _BODY["command"]
    assert DISPLAY_PLAN_FIELD not in payload and payload["effect_reach"] == reach
    nonce, raw, deadline = attachment.attachment()
    assert presentation_plan.decode_plan(presentation_plan.slots(payload), nonce, raw) is not None
    assert presentation_plan.plain_text_or_legacy(payload, nonce, raw, deadline) == (
        legacy.plain_text_command_inspection(payload)
    )


@pytest.mark.parametrize("features", [(), (DISPLAY_FEATURE,)])
def test_existing_pack_selection_strips_offer_on_older_runtime(monkeypatch, features):
    from codex_plugin_scanner.guard import native_runtime

    calls = []
    selections = []
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=Path("/synthetic")),
        capabilities=SimpleNamespace(features=features),
    )

    def selected():
        selections.append(1)
        return status

    def existing_process(path, args, **kwargs):
        calls.append((path, args, json.loads(kwargs["input_text"])))
        return '{"ok":true,"classes":[],"programs":[],"per_request":false}'

    monkeypatch.setattr(native_runtime, "native_runtime_status", selected)
    monkeypatch.setattr(native_runtime, "_run_native_process", existing_process)
    original = {"op": "reach", "command": "PRIVATE_COMMAND"}
    requested = {**original, DISPLAY_OFFER_FIELD: "{}"}
    assert pack.native_pack_request(requested, presentation=InspectionPresentation("explain"))["ok"] is True
    assert len(selections) == len(calls) == 1
    assert calls[0][1] == ("cloud-action", "pack")
    assert calls[0][2] == (requested if features else original)


def test_expired_stale_and_near_cap_offer_do_not_change_legacy(monkeypatch):
    from codex_plugin_scanner.guard.cli import inspection_presentation_wire as wire

    now = [100.0]
    monkeypatch.setattr(wire.time, "monotonic", lambda: now[0])
    payload = {**_BODY, "mode": "test"}
    attachment = InspectionPresentation("test")
    first = attachment.inspect_offer({}, 5.0)
    first_nonce = json.loads(first[DISPLAY_OFFER_FIELD])["nonce"]
    attachment.inspect_offer({}, 5.0)
    stale = {DISPLAY_PLAN_FIELD: _body_plan(first_nonce, payload)}
    attachment.take(stale)
    assert not stale
    nonce, raw, deadline = attachment.attachment()
    assert presentation_plan.decode_plan(presentation_plan.slots(payload), nonce, raw) is None
    assert presentation_plan.plain_text_or_legacy(payload, nonce, raw, deadline) == (
        legacy.plain_text_command_inspection(payload)
    )
    current = attachment.inspect_offer({}, 5.0)
    current_nonce = json.loads(current[DISPLAY_OFFER_FIELD])["nonce"]
    attachment.take({DISPLAY_PLAN_FIELD: _body_plan(current_nonce, payload)})
    nonce, raw, deadline = attachment.attachment()
    now[0] = deadline
    assert attachment.attachment() is None
    assert presentation_plan.plain_text_or_legacy(payload, nonce, raw, deadline) == (
        legacy.plain_text_command_inspection(payload)
    )
    request = {"command": "x" * (60 * 1024)}
    assert attachment.inspect_offer(request, 5.0) is request
    assert attachment.attachment() is None


def test_render_private_attachment_is_checked_after_redaction_and_never_in_json(monkeypatch):
    from codex_plugin_scanner.guard.cli import render

    payload = {**_BODY, "mode": "test"}
    attachment = InspectionPresentation("test")
    request = attachment.inspect_offer({}, 5.0)
    nonce = json.loads(request[DISPLAY_OFFER_FIELD])["nonce"]
    attachment.take({DISPLAY_PLAN_FIELD: _body_plan(nonce, payload)})

    # If the existing output sanitation changes a structural fact, the plan
    # made before sanitation is not interchangeable with the final payload.
    monkeypatch.setattr(render, "_RICH_AVAILABLE", False)
    monkeypatch.setattr(
        render,
        "_sanitize_payload_for_output",
        lambda value, **_kwargs: {**value, "rules": []},
    )
    old, new = io.StringIO(), io.StringIO()
    render.emit_guard_payload("command-inspection", payload, False, old)
    render.emit_guard_payload("command-inspection", payload, False, new, inspection_presentation=attachment)
    assert old.getvalue() == new.getvalue() and "PRIVATE_SYNTHETIC_RULE" not in new.getvalue()

    old, new = io.StringIO(), io.StringIO()
    render.emit_guard_payload("command-inspection", payload, True, old)
    render.emit_guard_payload("command-inspection", payload, True, new, inspection_presentation=attachment)
    assert old.getvalue() == new.getvalue() and DISPLAY_PLAN_FIELD not in new.getvalue()


@pytest.mark.parametrize("as_json", [False, True])
def test_cli_dispatch_uses_existing_request_and_no_private_payload_field(monkeypatch, tmp_path, as_json):
    from codex_plugin_scanner.guard import native_daemon_manage
    from codex_plugin_scanner.guard.cli import commands
    from codex_plugin_scanner.guard.cli import commands_dispatch_local as dispatch
    from codex_plugin_scanner.guard.cli import extension_controls_commands as controls

    # The facade initializes the actual shared dispatch namespace even when
    # this test is collected and run without any earlier command-facade import.
    assert dispatch._emit is commands._emit
    sent, emitted = [], []

    class Peer:
        def inspect_command(self, request, timeout=None):
            sent.append(request)
            response = dict(_BODY)
            if as_json:
                response[DISPLAY_PLAN_FIELD] = "UNSOLICITED"
                response[DISPLAY_OFFER_FIELD] = "UNSOLICITED"
            if not as_json:
                opt = json.loads(request[DISPLAY_OFFER_FIELD])
                response[DISPLAY_PLAN_FIELD] = _body_plan(opt["nonce"], {**response, "mode": "test"})
            return response

    monkeypatch.setattr(controls, "_client", lambda _home: Peer())
    monkeypatch.setattr(native_daemon_manage, "ensure_guard_daemon", forbidden)
    monkeypatch.setattr(dispatch, "_emit", lambda *a, **kw: emitted.append((a, kw)))
    args = Namespace(command_command="test", command_text=_BODY["command"], guard_home=str(tmp_path), json=as_json)
    assert dispatch._run_guard_command_inspection_command(args) == 0
    assert len(sent) == len(emitted) == 1
    (render_name, payload, json_mode), kwargs = emitted[0]
    assert render_name == "command-inspection" and json_mode is as_json
    assert payload == {**_BODY, "mode": "test"}
    assert DISPLAY_PLAN_FIELD not in payload and DISPLAY_OFFER_FIELD not in payload
    assert (DISPLAY_OFFER_FIELD in sent[0]) is (not as_json)
    assert ("inspection_presentation" in kwargs) is (not as_json)


@pytest.mark.parametrize("present", [False, True])
def test_unsolicited_reserved_fields_stripped_without_valid_offer(tmp_path, present):
    sent = []

    class Peer:
        def inspect_command(self, request, timeout=None):
            sent.append(request)
            return {**_BODY, DISPLAY_PLAN_FIELD: {"private": "UNSOLICITED"}, DISPLAY_OFFER_FIELD: 7}

    presentation = InspectionPresentation("test") if present else None
    payload = client.inspect_through_daemon(
        _BODY["command"],
        guard_home=tmp_path,
        workspace=tmp_path,
        home=tmp_path,
        client_for=lambda _: Peer(),
        ensure_daemon=forbidden,
        presentation=presentation,
    )
    assert payload == _BODY and len(sent) == 1
    assert (DISPLAY_OFFER_FIELD in sent[0]) is present
    assert presentation is None or presentation.attachment() is None


@pytest.mark.parametrize("features", [(), (DISPLAY_FEATURE,)])
def test_unsolicited_pack_fields_stripped_current_and_prior(monkeypatch, features):
    from codex_plugin_scanner.guard import native_runtime

    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=Path("/synthetic")),
        capabilities=SimpleNamespace(features=features),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda: status)
    result = {"ok": True, "classes": [], "programs": [], "per_request": False}
    monkeypatch.setattr(
        native_runtime,
        "_run_native_process",
        lambda *a, **kw: json.dumps(
            {
                **result,
                DISPLAY_OFFER_FIELD: "UNSOLICITED",
                DISPLAY_PLAN_FIELD: "UNSOLICITED",
            }
        ),
    )
    request = {"op": "reach", "command": "PRIVATE_COMMAND"}
    assert pack.native_pack_request(request) == result
    assert pack.native_pack_request({**request, DISPLAY_OFFER_FIELD: "{}"}) == result
    assert client.effect_reach("PRIVATE_COMMAND") == {
        "status": "ok",
        "mode": None,
        "classes": [],
        "programs": [],
        "per_request": False,
    }


def test_direct_json_and_plain_output_strip_unsolicited_reserved_fields(monkeypatch):
    from codex_plugin_scanner.guard.cli import render

    monkeypatch.setattr(render, "_RICH_AVAILABLE", False)
    payload = {**_BODY, "mode": "test"}
    unsolicited = {**payload, DISPLAY_PLAN_FIELD: {"private": "UNSOLICITED"}, DISPLAY_OFFER_FIELD: "UNSOLICITED"}
    for as_json in (False, True):
        old, new = io.StringIO(), io.StringIO()
        render.emit_guard_payload("command-inspection", payload, as_json, old)
        render.emit_guard_payload("command-inspection", unsolicited, as_json, new)
        assert old.getvalue() == new.getvalue()
        assert "UNSOLICITED" not in new.getvalue()
    assert DISPLAY_PLAN_FIELD in unsolicited and DISPLAY_OFFER_FIELD in unsolicited
