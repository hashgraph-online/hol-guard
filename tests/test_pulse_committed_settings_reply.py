"""Pulse mutations must return their committed public gate even if settings reads fail."""

from pathlib import Path

import pytest

from codex_plugin_scanner.guard.store import GuardStore


@pytest.mark.parametrize("action", ["disable", "recover"])
@pytest.mark.parametrize("projection", ["full", "read_failure", "encode_failure", "wrong_gate"])
def test_pulse_off_preserves_committed_gate_after_optional_settings_projection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, action: str, projection: str
) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import approval_gate
    from codex_plugin_scanner.guard.routes import pulse_calls

    gate = {"enabled": True, "configured": True, "pulse_enabled": False, "totp_enabled": True}
    events = []
    grant = object()

    def require(*_args, **kwargs):
        assert kwargs["purpose"] == "settings_write"
        assert kwargs["settings_change"] == {"kind": "pulse_disable"}
        events.append("require")
        return grant

    def disable(*_args, **kwargs):
        assert kwargs["approval_gate_grant"] is grant
        events.append("disable")
        return SimpleNamespace(to_dict=lambda: dict(gate))

    def recover(*_args, **kwargs):
        assert kwargs["approval_gate_input"].password == "synthetic-password"
        assert kwargs["approval_gate_input"].pulse_recovery_code == "synthetic-code"
        events.append("recover")
        return SimpleNamespace(to_dict=lambda: dict(gate))

    def view(_home, committed):
        assert committed == gate
        events.append("view")
        if projection == "read_failure":
            raise ValueError("synthetic unreadable settings")
        result = {"settings": {"approval_gate": committed}, "guard_home": "/synthetic"}
        if projection == "encode_failure":
            result["unsupported"] = object()
        elif projection == "wrong_gate":
            result["settings"]["approval_gate"] = {"pulse_enabled": True}
        return result

    monkeypatch.setattr(approval_gate, "require_high_risk", require)
    monkeypatch.setattr(approval_gate, "disable_pulse", disable)
    monkeypatch.setattr(approval_gate, "recover_pulse", recover)
    monkeypatch.setattr(pulse_calls, "_settings_with_gate", view)
    payload = (
        {"approval_pulse_request_id": "azr_1"}
        if action == "disable"
        else {"approval_password": "synthetic-password", "pulse_recovery_code": "synthetic-code"}
    )
    reply = pulse_calls.approval_gate_pulse(GuardStore(tmp_path / "guard-home"), {"action": action, "payload": payload})
    assert reply["status"] == 200 and reply["no_store"] is True
    assert events == (["require"] if action == "disable" else []) + [action, "view"]
    if projection == "full":
        assert reply["body"] == {"settings": {"approval_gate": gate}, "guard_home": "/synthetic"}
    else:
        assert reply["body"] == {"approval_gate": gate}


@pytest.mark.parametrize("action", ["disable", "recover"])
def test_uncommitted_pulse_off_refusal_never_becomes_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    from codex_plugin_scanner.guard import approval_gate
    from codex_plugin_scanner.guard.routes import pulse_calls

    def refuse(*_args, **_kwargs):
        raise approval_gate.ApprovalGateError("approval_gate_required", "Synthetic refusal")

    def view(*_args):
        pytest.fail("Uncommitted operation must not project settings")

    monkeypatch.setattr(approval_gate, "require_high_risk", refuse)
    monkeypatch.setattr(approval_gate, "recover_pulse", refuse)
    monkeypatch.setattr(pulse_calls, "_settings_with_gate", view)
    reply = pulse_calls.approval_gate_pulse(
        GuardStore(tmp_path / "guard-home"),
        {
            "action": action,
            "payload": {"approval_password": "synthetic-password", "pulse_recovery_code": "synthetic-code"},
        },
    )
    assert reply["status"] == 403 and reply["no_store"] is True
    assert reply["body"]["error"] == "approval_gate_required"
    assert "approval_gate" not in reply["body"]
