"""Blood's native bridge never reports a fresh grant before consuming it."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.native_protect_request import _possible_blood_update
from tests.test_guard_package_policy_resolve_bridge import _reply, _Store, _verdict_patch, bridge


@pytest.mark.parametrize("succeeds", [True, False])
def test_blood_wrapper_requires_a_successful_consuming_claim(monkeypatch: pytest.MonkeyPatch, succeeds: bool) -> None:
    store = _Store({"action": "allow", "decision_id": 1})
    monkeypatch.setattr(
        store,
        "claim_approval_reuse_decision",
        lambda _row, *, now: store.claims.append(now) or succeeds,
    )
    monkeypatch.setattr(
        bridge,
        "apply_package_evaluation_patch",
        lambda eval_, patch: SimpleNamespace(**{**vars(eval_), **patch}),
    )

    def transport(request: dict[str, object], *_a: object, **_kw: object) -> dict[str, object]:
        if request.get("claim_succeeded") is False:
            return _reply(patch=_verdict_patch("require-reapproval"))
        return _reply(claim="store", claim_disposition="consumed", reused=True)

    monkeypatch.setattr(bridge, "_transport", transport)
    evaluation = SimpleNamespace(
        policy_action="require-reapproval", reasons=[{"code": "blood_update_resolution"}], packages=[]
    )
    artifact = SimpleNamespace(harness="codex", artifact_id="command:blood", publisher=None)
    result, disposition, reused = bridge.native_resolve_stored_package_policy(
        evaluation,
        store=store,
        artifact=artifact,
        artifact_hash="hash",
        workspace_dir=Path("/synthetic"),
        now="2026-01-01T00:00:00Z",
        policy_workspaces=("ws",),
        current_action=None,
        claim_saved_approval=True,
    )
    assert len(store.claims) == 1
    assert result.policy_action == ("allow" if succeeds else "require-reapproval")
    assert disposition == ("consumed" if succeeds else None)
    assert bool(reused) is succeeds


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        (["blood", "pkg", "update"], True),
        (["blood", "--json", "pkg", "--offline", "update", "csv"], True),
        ([r"C:\synthetic\blood.exe", "pkg", "update"], True),
        ([r"C:blood.exe", "pkg", "update"], True),
        (["//tools/blood", "pkg", "update"], True),
        (["blood", "pkg", "remove", "update"], False),
        (["blood", "pkg", "update", "--help"], False),
        (["blood", "pkg", "update", "-h"], False),
        (["blood", "pkg", "--path", "add", "update", "csv"], True),
        (["blood", "pkg", "info"], False),
        (["other", "pkg", "update"], False),
    ],
)
def test_unsupported_runtime_guard_only_identifies_possible_literal_blood_updates(
    command: list[str], expected: bool
) -> None:
    assert _possible_blood_update(command) is expected
