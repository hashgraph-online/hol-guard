"""Native-review reuse holds closed whenever the native resident gives no answer.

The consume, the exact peek and the claim are all resident-owned. With the
resident unavailable, none may allow, and the single-use grant stays unspent.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_guard_store, native_store_policy, store_policy
from codex_plugin_scanner.guard.native_hook_review_binding import (
    native_review_settle,
    native_review_settle_claimed_payload,
)
from codex_plugin_scanner.guard.native_hook_review_pause import PauseSelection, native_hook_review_claimed_selection
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.store import GuardStore

_IDENTITY = f"native-review-v4:{'a' * 64}:deny:review:review:native_sensitive_access_review"
_ARTIFACT = "claude-code:native-pretool:Bash"


def _resolved_allow(store: GuardStore, workspace: str, *, action: str = "allow") -> None:
    now = datetime.now(timezone.utc).isoformat()
    with store._connect() as connection:
        connection.execute(
            """insert into approval_requests
               (request_id, harness, artifact_id, artifact_name, artifact_type, artifact_hash,
                policy_action, recommended_scope, changed_fields_json, source_scope, config_path,
                workspace, launch_target, review_command, approval_url, status, resolution_action,
                resolution_scope, created_at, resolved_at)
               values ('r1', 'claude-code', ?, 'Bash', 'native_review', ?, 'require-reapproval', 'once',
                       '[]', 'workspace', '/cfg', ?, 'cat .env', 'cmd', 'http://127.0.0.1/a', 'resolved',
                       ?, 'once', ?, ?)""",
            (_ARTIFACT, _IDENTITY, workspace, action, now, now),
        )


def _effects(store: GuardStore) -> int:
    with store._connect() as connection:
        return int(connection.execute("select count(*) from guard_continuation_effects").fetchone()[0])


def test_consume_refuses_and_spends_nothing_without_the_resident(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    _resolved_allow(store, str(tmp_path))
    monkeypatch.setattr(native_guard_store, "ensure_resident_prerequisite", lambda _home, **_kwargs: False)
    kwargs = {
        "harness": "claude-code",
        "artifact_id": _ARTIFACT,
        "tool_name": "Bash",
        "launch_target": "cat .env",
        "workspace": tmp_path,
        "identity": _IDENTITY,
    }

    with pytest.raises(sqlite3.OperationalError):
        store.consume_native_review_approval(
            harness="claude-code",
            artifact_id=_ARTIFACT,
            artifact_name="Bash",
            artifact_hash=_IDENTITY,
            launch_target="cat .env",
            workspace=str(tmp_path),
            now=datetime.now(timezone.utc).isoformat(),
        )
    assert native_review_settle(store, **kwargs, spend=True) is None
    assert _effects(store) == 0


def test_settle_spends_an_approve_once_only_when_asked(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    _resolved_allow(store, str(tmp_path))
    kwargs = {
        "harness": "claude-code",
        "artifact_id": _ARTIFACT,
        "tool_name": "Bash",
        "launch_target": "cat .env",
        "workspace": tmp_path,
        "identity": _IDENTITY,
    }

    assert native_review_settle(store, **kwargs, spend=False) is None
    assert _effects(store) == 0
    assert native_review_settle(store, **kwargs, spend=True) == "allowed"
    assert native_review_settle(store, **kwargs, spend=True) is None
    assert _effects(store) == 1


def test_a_peek_keeps_the_approve_once_for_the_next_retry(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    _resolved_allow(store, str(tmp_path))
    kwargs = {
        "harness": "claude-code",
        "artifact_id": _ARTIFACT,
        "tool_name": "Bash",
        "launch_target": "cat .env",
        "workspace": tmp_path,
        "identity": _IDENTITY,
    }

    assert native_review_settle(store, **kwargs, spend=False, peek=True) == "pending"
    assert native_review_settle(store, **kwargs, spend=False, peek=True) == "pending"
    assert _effects(store) == 0
    assert native_review_settle(store, **kwargs, spend=True) == "allowed"
    assert native_review_settle(store, **kwargs, spend=False, peek=True) is None
    assert _effects(store) == 1


def test_a_peek_still_reports_keep_blocked(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    _resolved_allow(store, str(tmp_path), action="block")
    kwargs = {
        "harness": "claude-code",
        "artifact_id": _ARTIFACT,
        "tool_name": "Bash",
        "launch_target": "cat .env",
        "workspace": tmp_path,
        "identity": _IDENTITY,
    }

    assert native_review_settle(store, **kwargs, spend=False, peek=True) == "blocked"
    assert _effects(store) == 0


def _claimed(
    store: GuardStore,
    tmp_path: Path,
    *,
    claim: bool,
    claimed_saved_allow_hash: str = _IDENTITY,
    claimed_approval_request_id: str | None = None,
) -> bool:
    return (
        native_review_settle(
            store,
            harness="claude-code",
            artifact_id=_ARTIFACT,
            tool_name="Bash",
            launch_target="cat .env",
            workspace=tmp_path,
            identity=_IDENTITY,
            spend=claim,
            claimed_saved_allow_hash=claimed_saved_allow_hash,
            claimed_approval_request_id=claimed_approval_request_id,
        )
        == "allowed"
    )


def test_peek_denies_when_the_resident_gives_no_answer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    # Reach the resident round trip: key material exists and the verifier is provisioned.
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda create=False: (b"k" * 32, "key-id"))
    monkeypatch.setattr(store_policy, "provision_native_policy_verifier_key", lambda *_args: None)
    monkeypatch.setattr(store_policy, "_resident_request", lambda **_kwargs: None)

    with pytest.raises(ValueError, match="native_policy_decision_lookup_unavailable"):
        store.peek_local_once_approval(
            harness="claude-code",
            artifact_id=_ARTIFACT,
            artifact_hash=_IDENTITY,
            workspace=str(tmp_path),
            publisher=None,
            now=datetime.now(timezone.utc).isoformat(),
        )


def test_claimed_allow_denies_when_the_resident_gives_no_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    _record_once(store, tmp_path)

    calls: list[str] = []

    def unavailable(method: str, _args: object) -> object:
        if method == "hook_review_pause_effect" and isinstance(_args, dict):
            effect_args = _args
            calls.append(str(effect_args.get("method")) if isinstance(effect_args, dict) else method)
        else:
            calls.append(method)
        raise native_guard_store.NativeGuardStoreUnavailable("native_guard_store_unavailable")

    monkeypatch.setattr(store, "_native_store_call", unavailable)

    # Neither a claim nor a live completion repeats a call that may have landed.
    for claim in (False, True):
        calls.clear()
        assert _claimed(store, tmp_path, claim=claim) is False
        assert calls == ["settle_claimed_native_review"]


def test_claimed_allow_provisions_the_resident_verifier_before_settling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _record_once(store, tmp_path)
    key, _key_id = store._policy_integrity_secret_material(create=False)
    assert key is not None

    steps: list[object] = []
    monkeypatch.setattr(store, "_provision_resident_verifier", lambda given=None: steps.append(given))

    def settle(method: str, _args: object) -> object:
        if method == "hook_review_pause_effect" and isinstance(_args, dict):
            effect_args = _args
            steps.append(effect_args.get("method") if isinstance(effect_args, dict) else method)
        else:
            steps.append(method)
        return "allowed"

    monkeypatch.setattr(store, "_native_store_call", settle)

    # A resident that restarted without its verifier is served again from the
    # keyring key the settle already read, as the policy lookup does.
    assert _claimed(store, tmp_path, claim=False) is True
    assert steps == [key, "settle_claimed_native_review"]


def test_a_mismatched_verifier_leaves_the_block_check_and_the_spend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "guard-home")

    def mismatched(_key: object = None) -> None:
        raise NativePolicySnapshotError("native_policy_verifier_key_mismatch")

    sent: list[dict[str, object]] = []

    def settle(method: str, args: dict[str, object]) -> object:
        observed_method = method
        observed_args = args
        if method == "hook_review_pause_effect":
            effect_args = args
            if isinstance(effect_args, dict):
                observed_method = str(effect_args.get("method"))
                nested_args = effect_args.get("args")
                if isinstance(nested_args, dict):
                    observed_args = nested_args
        sent.append({"method": observed_method, **observed_args})
        return "blocked"

    monkeypatch.setattr(store, "_provision_resident_verifier", mismatched)
    monkeypatch.setattr(store, "_native_store_call", settle)

    # The claimed allow reads as no authority without the key, but the saved
    # Keep blocked still answers.
    assert (
        native_review_settle(
            store,
            harness="claude-code",
            artifact_id=_ARTIFACT,
            tool_name="Bash",
            launch_target="cat .env",
            workspace=tmp_path,
            identity=_IDENTITY,
            spend=True,
            claimed_saved_allow_hash=_IDENTITY,
        )
        == "blocked"
    )
    assert [call["method"] for call in sent] == ["settle_claimed_native_review"]
    assert "integrity_key_b64" not in sent[0]


def test_a_resident_without_the_combined_settle_is_not_asked_step_by_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda create=False: (b"k" * 32, "key-id"))
    monkeypatch.setattr(store, "_provision_resident_verifier", lambda _key=None: None)
    calls: list[tuple[str, str | None]] = []

    def unknown(method: str, _args: dict[str, object]) -> object:
        if method == "hook_review_pause_effect":
            calls.append((method, str(_args.get("method"))))
        else:
            calls.append((method, None))
        error = native_guard_store.NativeGuardStoreUnavailable("native_guard_store_method_unknown")
        error.reason = "native_guard_store_method_unknown"
        raise error

    monkeypatch.setattr(store, "_native_store_call", unknown)

    # The settle is never split into separate spends: the unanswered call
    # reads as no allow.
    settled = native_review_settle(
        store,
        harness="claude-code",
        artifact_id=_ARTIFACT,
        tool_name="Bash",
        launch_target="cat .env",
        workspace=tmp_path,
        identity=_IDENTITY,
        spend=True,
        claimed_saved_allow_hash=_IDENTITY,
    )
    assert settled is None
    assert calls == [
        ("hook_review_pause_effect", "settle_claimed_native_review"),
        ("settle_claimed_native_review", None),
    ]


def _record_once(store: GuardStore, tmp_path: Path, *, request_id: str = "r1") -> None:
    now = datetime.now(timezone.utc)
    approval_id = store.record_local_once_approval(
        request_id=request_id,
        harness="claude-code",
        artifact_id=_ARTIFACT,
        artifact_hash=_IDENTITY,
        workspace=str(tmp_path),
        publisher=None,
        action="allow",
        created_at=now.isoformat(),
        expires_at=(now + timedelta(hours=1)).isoformat(),
    )
    assert approval_id is not None


def test_claimed_pause_spends_only_selected_reuse(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _record_once(store, tmp_path)

    def select(*, saved: bool = False, claim: bool = True, deadline: int | None = None) -> PauseSelection:
        return native_hook_review_claimed_selection(
            store,
            harness="claude-code",
            artifact_id=_ARTIFACT,
            tool_name="Bash",
            launch_target="cat .env",
            workspace=tmp_path,
            identity=_IDENTITY,
            claimed_saved_allow_hash=_IDENTITY,
            claimed_approval_request_id="r1",
            inputs={
                "saved_decision": saved,
                "custom_response": False,
                "containment_receipt_only": False,
                "package_response": True,
            },
            claim_saved_approval=claim,
            spend_before_ms=deadline,
        )

    assert select(saved=True) == PauseSelection("saved_decision")
    assert select(deadline=1) == PauseSelection("reuse", "pending")
    assert select(claim=False) == PauseSelection("reuse", "allowed")
    assert select() == PauseSelection("reuse", "allowed")
    assert select() == PauseSelection("package_response")


def test_claimed_allow_settles_the_exact_once_approval_in_the_resident(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _record_once(store, tmp_path)

    # A live completion reads the allow without spending it; a retry spends it once.
    assert _claimed(store, tmp_path, claim=False) is True
    assert _claimed(store, tmp_path, claim=True) is True
    assert _claimed(store, tmp_path, claim=True) is False
    assert _claimed(store, tmp_path, claim=False) is False


def test_claimed_allow_refuses_another_identity_or_request(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _record_once(store, tmp_path)
    other = _IDENTITY.replace("a" * 64, "b" * 64)

    assert _claimed(store, tmp_path, claim=True, claimed_saved_allow_hash=other) is False
    assert _claimed(store, tmp_path, claim=True, claimed_approval_request_id="another-request") is False
    # Neither refusal spent the approval.
    assert _claimed(store, tmp_path, claim=True) is True


def test_a_claimed_retry_keeps_the_users_block_before_its_claimed_allow(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _record_once(store, tmp_path)
    _resolved_allow(store, str(tmp_path), action="block")

    # Keep blocked answers first, and the once-approval stays unspent.
    for claim in (True, False):
        assert (
            native_review_settle(
                store,
                harness="claude-code",
                artifact_id=_ARTIFACT,
                tool_name="Bash",
                launch_target="cat .env",
                workspace=tmp_path,
                identity=_IDENTITY,
                spend=claim,
                claimed_saved_allow_hash=_IDENTITY,
            )
            == "blocked"
        )
    with store._connect() as connection:
        connection.execute("delete from approval_requests")
    assert _claimed(store, tmp_path, claim=True) is True


def test_a_claimed_retry_without_its_allow_spends_an_approve_once(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _resolved_allow(store, str(tmp_path))

    # A live completion that does not claim spends nothing; a retry that
    # claims falls through to the approve-once in the same call, once.
    assert _claimed(store, tmp_path, claim=False) is False
    assert _effects(store) == 0
    assert _claimed(store, tmp_path, claim=True) is True
    assert _claimed(store, tmp_path, claim=True) is False
    assert _effects(store) == 1


def test_claim_denies_when_the_resident_gives_no_answer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    decision = {
        "action": "allow",
        "approval_id": "approval-1",
        "request_id": "r1",
        "scope": "artifact",
        "source": "local-once",
    }
    # The claim is the spend, and it is resident-owned.
    monkeypatch.setattr(native_store_policy, "_resident_request", lambda **_kwargs: None)

    assert store.claim_approval_reuse_decision(decision, consume_local_once=True) is False


def test_final_claim_accepts_only_the_exact_retry_deny() -> None:
    from codex_plugin_scanner.guard.hook_review.hook_fail_closed import kept_for_retry

    deny = kept_for_retry("pi")
    replies = iter([deny, {**deny, "decision": "allow"}, kept_for_retry("hermes")])

    class Store:
        def settle_claimed_native_review_payload(self, **kwargs: object) -> dict[str, object]:
            assert kwargs["final_review"] == {"approval_reuse_status": "accepted"}
            return next(replies)

    def finish() -> object:
        return native_review_settle_claimed_payload(
            Store(),
            harness="pi",
            payload={"tool_name": "Bash", "tool_input": {"command": "echo demo"}},
            workspace=None,
            identity=_IDENTITY,
            claimed_saved_allow_hash=_IDENTITY,
            claimed_approval_request_id="request-1",
            spend=True,
            final_response={"approval_reuse_status": "accepted"},
        )

    assert finish() == deny
    assert finish() is None
    assert finish() is None


def test_claimed_payload_transport_leaves_identity_facts_to_rust(tmp_path: Path) -> None:
    sent: dict[str, object] = {}

    class Store:
        def settle_claimed_native_review_payload(self, **kwargs: object) -> str:
            sent.update(kwargs)
            return "allowed"

    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "echo demo"},
        "tool_response": "x" * (5 * 1024 * 1024),
    }
    assert (
        native_review_settle_claimed_payload(
            Store(),
            harness="codex",
            payload=payload,
            workspace=tmp_path,
            identity=_IDENTITY,
            claimed_saved_allow_hash=_IDENTITY,
            claimed_approval_request_id="request-1",
            spend=True,
            spend_before_ms=123,
        )
        == "allowed"
    )
    assert sent["payload"] == {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "echo demo"},
        "_guard_hook_harness": "codex",
    }
    assert "artifact_id" not in sent
    assert "launch_target" not in sent
    assert sent["spend_before_ms"] == 123
