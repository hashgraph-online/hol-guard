"""An unconfirmed native repair claim cannot be issued again."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard import native_transition_files as transport
from codex_plugin_scanner.guard.runtime_transition import TransitionError


@pytest.mark.parametrize("reply", [None, True, float("nan"), 31.0, 20.0])
def test_authorize_claim_never_retries_after_send(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply: object
) -> None:
    calls = []
    capabilities = SimpleNamespace(features={"codex-repair-authorize-claim-v1"})
    monkeypatch.setattr(
        native_runtime, "native_runtime_status", lambda **kw: SimpleNamespace(capabilities=capabilities)
    )

    def send(op: str, home: Path, **fields: object) -> object:
        calls.append(op)
        assert home == tmp_path
        assert fields["kind"] == "repair"
        assert fields["deadline"] == 30.0
        assert "retirement" not in fields
        return reply

    monkeypatch.setattr(transport, "publication", send)
    monkeypatch.setattr(transport, "authorize_plan", lambda *a: pytest.fail("replayed the claim"))

    def claim() -> float:
        return transport.claim_repair(
            tmp_path,
            expires_at="2026-11-17T12:00:00Z",
            deadline=30.0,
            grant_id="grant",
            subject="subject",
            owner_operation_id="owner",
            owner_pid=42,
        )

    if reply == 20.0:
        assert claim() == reply
    else:
        with pytest.raises(TransitionError, match="native_transition_invalid"):
            claim()
    assert calls == ["repair_authorize"]
