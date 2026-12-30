"""The stored-policy bridge hydrates facts and fails closed on any bad native reply."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_package_policy_resolve as bridge
from codex_plugin_scanner.guard import native_package_protect_finalize as finalize
from codex_plugin_scanner.guard.runtime import command_queue_drain


class _Store:
    guard_home = Path("/tmp/guard-home-bridge")

    def __init__(self, decision: dict[str, object] | None) -> None:
        self.decision = decision
        self.claims: list[str] = []

    def resolve_policy_decision_lookup(self, *_args: object, **_kwargs: object) -> dict[str, object]:
        return {"decision": self.decision, "ignored_local_integrity": None}

    def approval_reuse_diagnostic(self, *_args: object) -> tuple[None, None]:
        return None, None

    def claim_approval_reuse_decision(self, _decision: object, *, now: str) -> bool:
        self.claims.append(now)
        return False


class _DaemonResolutionStore(_Store):
    def resolve_policy_decision_lookup(self, *_args: object, **_kwargs: object) -> dict[str, object]:
        return {"decision": None, "ignored_local_integrity": "tampered"}


def _call(store: _Store, **overrides: object) -> tuple[object, ...]:
    evaluation = SimpleNamespace(policy_action="review", reasons=(), packages=())
    artifact = SimpleNamespace(harness="codex", artifact_id="command:npm", publisher=None)
    kwargs: dict[str, object] = {
        "store": store,
        "artifact": artifact,
        "artifact_hash": "hash",
        "workspace_dir": Path("/work"),
        "now": "2026-07-17T00:00:00Z",
        "policy_workspaces": ("ws",),
        "current_action": None,
        "claim_saved_approval": True,
    }
    kwargs.update(overrides)
    return bridge.native_resolve_stored_package_policy(evaluation, **kwargs)  # type: ignore[arg-type]


def test_no_saved_facts_skips_the_resident(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> dict[str, object]:
        raise AssertionError("resident must not be called")

    monkeypatch.setattr(bridge, "_transport", forbidden)
    evaluation, disposition, reused = _call(_Store(None))
    assert evaluation.policy_action == "review"  # type: ignore[attr-defined]
    assert (disposition, reused) == (None, None)


def test_finalize_stored_policy_preserves_lookup_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        finalize,
        "_hydrate",
        lambda *_args, **_kwargs: {"ignored_integrity": True, "authority": None},
    )
    artifact = type("Artifact", (), {"harness": "codex", "artifact_id": "command:npm", "publisher": "npm"})()
    stored = finalize.package_protect_stored_policy(
        _Store(None),
        artifact=artifact,
        artifact_hash="hash",
        workspace_dir=Path("/work"),
        now="2026-07-17T00:00:00Z",
        policy_workspaces=("/workspace", "/workspace/linked"),
    )
    assert stored["policy_workspaces"] == ["/workspace", "/workspace/linked"]
    assert stored["publisher"] == "npm"


@pytest.mark.parametrize(
    "payload",
    [
        {
            "patch": {},
            "claim": "bogus",
            "claim_disposition": None,
            "reused": False,
            "decision": None,
            "authority": None,
        },
        {
            "patch": {},
            "claim": None,
            "claim_disposition": "maybe",
            "reused": False,
            "decision": None,
            "authority": None,
        },
        {
            "patch": [],
            "claim": None,
            "claim_disposition": None,
            "reused": False,
            "decision": None,
            "authority": None,
        },
        {"patch": {}, "claim": None, "claim_disposition": None},
    ],
)
def test_malformed_reply_fails_closed(monkeypatch: pytest.MonkeyPatch, payload: dict[str, object]) -> None:
    monkeypatch.setattr(bridge, "_transport", lambda *_a, **_k: payload)
    decision = {"action": "allow", "decision_id": 1}
    with pytest.raises(bridge.NativePackagePolicyResolveError):
        _call(_Store(decision))


def _verdict_patch(policy_action: str) -> dict[str, object]:
    return {
        "decision": policy_action,
        "policy_action": policy_action,
        "risk_summary": policy_action,
        "record_monitor_evidence": False,
        "user_copy": {
            "title": policy_action,
            "summary": policy_action,
            "next_step": None,
            "dashboard_url": None,
            "harness_message": policy_action,
        },
    }


def test_failed_claim_repeats_the_request_with_the_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    requests: list[dict[str, object]] = []
    replies = iter(
        [
            {
                "patch": _verdict_patch("allow"),
                "claim": "store",
                "claim_disposition": "retained",
                "reused": True,
                "decision": None,
                "authority": None,
            },
            {
                "patch": _verdict_patch("review"),
                "claim": None,
                "claim_disposition": None,
                "reused": False,
                "decision": None,
                "authority": None,
            },
        ]
    )

    def transport(request: dict[str, object], *_args: object, **_kwargs: object) -> dict[str, object]:
        requests.append(dict(request))
        return next(replies)

    monkeypatch.setattr(bridge, "_transport", transport)
    monkeypatch.setattr(bridge, "apply_package_evaluation_patch", lambda evaluation, _patch: evaluation)
    store = _Store({"action": "allow", "decision_id": 1})
    _evaluation, disposition, reused = _call(store)
    assert store.claims == ["2026-07-17T00:00:00Z"]
    assert "claim_succeeded" not in requests[0]
    assert requests[1]["claim_succeeded"] is False
    assert (disposition, reused) == (None, None)


def test_daemon_resolution_rehydrates_store_facts_before_reuse(monkeypatch: pytest.MonkeyPatch) -> None:
    requests: list[dict[str, object]] = []
    decision = {"action": "allow", "decision_id": 9, "request_id": "req-9"}
    daemon = {"base_url": "http://127.0.0.1:1", "auth_token": "token"}
    replies = iter(
        [
            {
                "patch": _verdict_patch("allow"),
                "claim": None,
                "claim_disposition": None,
                "reused": True,
                "decision": decision,
                "authority": daemon,
            },
            {
                "patch": _verdict_patch("allow"),
                "claim": None,
                "claim_disposition": None,
                "reused": True,
                "decision": decision,
                "authority": None,
            },
        ]
    )

    def transport(request: dict[str, object], *_args: object, **_kwargs: object) -> dict[str, object]:
        requests.append(dict(request))
        return next(replies)

    monkeypatch.setattr(bridge, "_transport", transport)
    monkeypatch.setattr(bridge, "apply_package_evaluation_patch", lambda evaluation, _patch: evaluation)
    monkeypatch.setattr(bridge, "_approval_request", lambda *_args: {"request_id": "req-9"})
    monkeypatch.setattr(bridge, "_bundle_rules", lambda *_args: [{"ruleId": "rule-9"}])

    _evaluation, disposition, reused = _call(_DaemonResolutionStore(None), claim_saved_approval=False)

    assert len(requests) == 2
    assert requests[1]["decision"] == decision
    assert requests[1]["approval_request"] == {"request_id": "req-9"}
    assert requests[1]["bundle_rules"] == [{"ruleId": "rule-9"}]
    assert requests[1]["ignored_integrity"] is False
    assert requests[1]["daemon_authority"] is True
    assert disposition is None
    assert reused == decision


class _MovingStore(_Store):
    """A saved allow whose revision a sibling approval moves before the first claim."""

    def __init__(self, decisions: list[dict[str, object]], outcomes: list[bool]) -> None:
        super().__init__(decisions[0])
        self._decisions = iter(decisions)
        self._outcomes = iter(outcomes)

    def resolve_policy_decision_lookup(self, *_args: object, **_kwargs: object) -> dict[str, object]:
        self.decision = next(self._decisions)
        return {"decision": self.decision, "ignored_local_integrity": None}

    def claim_approval_reuse_decision(self, decision: object, *, now: str) -> bool:
        assert isinstance(decision, dict)
        self.claims.append(str(decision["_approval_authority_revision"]))
        return next(self._outcomes)


def _reuse_store_reply() -> dict[str, object]:
    reply: dict[str, object] = {
        "patch": _verdict_patch("allow"),
        "claim": "store",
        "claim_disposition": "retained",
        "reused": True,
        "decision": None,
        "authority": None,
    }
    return reply


def test_a_claim_refused_for_a_moved_revision_reads_the_allow_again(monkeypatch: pytest.MonkeyPatch) -> None:
    requests: list[dict[str, object]] = []

    def transport(request: dict[str, object], *_args: object, **_kwargs: object) -> dict[str, object]:
        requests.append(dict(request))
        return _reuse_store_reply()

    monkeypatch.setattr(bridge, "_transport", transport)
    monkeypatch.setattr(bridge, "apply_package_evaluation_patch", lambda evaluation, _patch: evaluation)
    saved: dict[str, object] = {"action": "allow", "decision_id": 7}
    store = _MovingStore(
        [{**saved, "_approval_authority_revision": 4}, {**saved, "_approval_authority_revision": 5}],
        [False, True],
    )

    _evaluation, disposition, reused = _call(store)

    assert store.claims == ["4", "5"]
    assert all("claim_succeeded" not in request for request in requests)
    assert disposition == "retained"
    assert reused == {**saved, "_approval_authority_revision": 5}


def test_every_sibling_in_a_full_bulk_approval_landing_first_still_allows(monkeypatch: pytest.MonkeyPatch) -> None:
    # Guard settles one Cloud Review job per drain worker plus the main
    # worker's at once. Each sibling moves the authority revision twice before
    # this claim: once when its allow is stored and once when its own install
    # claims it.
    moves = 2 * command_queue_drain.REVIEW_DRAIN_WORKERS

    def transport(request: dict[str, object], *_args: object, **_kwargs: object) -> dict[str, object]:
        if request.get("claim_succeeded") is False:
            return _reply(patch=_verdict_patch("review"))
        return _reuse_store_reply()

    monkeypatch.setattr(bridge, "_transport", transport)
    monkeypatch.setattr(bridge, "apply_package_evaluation_patch", lambda evaluation, _patch: evaluation)
    saved: dict[str, object] = {"action": "allow", "decision_id": 7}
    store = _MovingStore(
        [{**saved, "_approval_authority_revision": revision} for revision in range(1, moves + 2)],
        [False] * moves + [True],
    )

    _evaluation, disposition, reused = _call(store)

    assert store.claims == [str(revision) for revision in range(1, moves + 2)]
    assert disposition == "retained"
    assert reused == {**saved, "_approval_authority_revision": moves + 1}


def test_a_claim_refused_at_an_unmoved_revision_is_not_tried_again(monkeypatch: pytest.MonkeyPatch) -> None:
    replies = iter([_reuse_store_reply(), _reply(patch=_verdict_patch("review"))])
    monkeypatch.setattr(bridge, "_transport", lambda *_args, **_kwargs: next(replies))
    monkeypatch.setattr(bridge, "apply_package_evaluation_patch", lambda evaluation, _patch: evaluation)
    saved: dict[str, object] = {"action": "allow", "decision_id": 7, "_approval_authority_revision": 4}
    store = _MovingStore([saved, saved], [False])

    _evaluation, disposition, reused = _call(store)

    assert store.claims == ["4"]
    assert (disposition, reused) == (None, None)


def test_a_different_row_at_the_new_revision_is_not_claimed_in_its_place(monkeypatch: pytest.MonkeyPatch) -> None:
    replies = iter([_reuse_store_reply(), _reply(patch=_verdict_patch("review"))])
    monkeypatch.setattr(bridge, "_transport", lambda *_args, **_kwargs: next(replies))
    monkeypatch.setattr(bridge, "apply_package_evaluation_patch", lambda evaluation, _patch: evaluation)
    store = _MovingStore(
        [
            {"action": "allow", "decision_id": 7, "_approval_authority_revision": 4},
            {"action": "allow", "decision_id": 8, "_approval_authority_revision": 5},
        ],
        [False],
    )

    _evaluation, disposition, reused = _call(store)

    assert store.claims == ["4"]
    assert (disposition, reused) == (None, None)


def _reply(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "patch": _verdict_patch("allow"),
        "claim": None,
        "claim_disposition": None,
        "reused": False,
        "decision": None,
        "authority": None,
    }
    payload.update(overrides)
    return payload


def test_empty_patch_does_not_skip_a_saved_approval(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bridge, "_transport", lambda *_args, **_kwargs: _reply(patch={}))
    with pytest.raises(bridge.NativePackagePolicyResolveError):
        _call(_Store({"action": "allow", "decision_id": 1}))


def test_incomplete_patch_does_not_skip_a_saved_block(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        bridge,
        "_transport",
        lambda *_args, **_kwargs: _reply(patch={"policy_action": "block"}),
    )
    with pytest.raises(bridge.NativePackagePolicyResolveError):
        _call(_Store({"action": "block", "decision_id": 1}))


def test_unclaimed_allow_and_failed_retry_reuse_are_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    def transport(request: dict[str, object], *_args: object, **_kwargs: object) -> dict[str, object]:
        if request.get("claim_succeeded") is False:
            return _reply(reused=True)
        return _reply(claim="store", claim_disposition="consumed", reused=True)

    monkeypatch.setattr(bridge, "_transport", transport)
    saved = {"action": "allow", "decision_id": 1}
    with pytest.raises(bridge.NativePackagePolicyResolveError):
        _call(_Store(saved), claim_saved_approval=False)
    with pytest.raises(bridge.NativePackagePolicyResolveError):
        _call(_Store(saved))


def test_a_new_allow_without_reuse_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bridge, "_transport", lambda *_args, **_kwargs: _reply())
    with pytest.raises(bridge.NativePackagePolicyResolveError):
        _call(_Store({"action": "block", "decision_id": 1}))


def test_stale_family_block_keeps_the_current_evaluation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bridge, "_transport", lambda *_args, **_kwargs: _reply(patch={}))
    monkeypatch.setattr(bridge, "_bundle_rules", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(bridge, "apply_package_evaluation_patch", lambda evaluation, patch: (evaluation, patch)[0])
    decision = {
        "action": "block",
        "artifact_hash": None,
        "artifact_id": "family:package-request",
        "decision_id": 3,
        "owner": "rule-1",
        "scope": "harness",
        "source": "policy-bundle",
    }
    evaluation, disposition, reused = _call(_Store(decision))
    assert evaluation.policy_action == "review"  # type: ignore[attr-defined]
    assert (disposition, reused) == (None, None)


def test_blood_update_requires_the_new_resolver_and_never_accepts_a_retained_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    view = {
        "policy_action": "require-reapproval",
        "reasons": [{"code": "blood_update_resolution"}],
        "packages": [],
    }
    evaluation = SimpleNamespace(policy_action="require-reapproval")

    def transport(_request: object, _guard_home: object, *, feature: str, **_kwargs: object) -> dict[str, object]:
        calls.append(feature)
        return _reply(claim="store", claim_disposition="retained", reused=True)

    monkeypatch.setattr(bridge, "_transport", transport)
    with pytest.raises(bridge.NativePackagePolicyResolveError):
        bridge._call(
            {"evaluation": view, "decision": {"action": "allow"}},
            Path("/synthetic"),
            evaluation=evaluation,
            claim_saved_approval=True,
        )
    assert calls == [bridge._BLOOD_FRESH_FEATURE]


def test_blood_update_missing_native_resolution_marker_fails_before_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    artifact = SimpleNamespace(
        harness="codex",
        artifact_id="command:blood",
        publisher=None,
        metadata={"package_manager": "blood", "intent_kind": "sync", "notes": ["blood pkg update"]},
    )
    store = _Store(None)
    monkeypatch.setattr(store, "resolve_policy_decision_lookup", lambda *_a, **_kw: pytest.fail("unexpected lookup"))
    with pytest.raises(bridge.NativePackagePolicyResolveError, match="marker unavailable"):
        _call(store, artifact=artifact)
    assert not store.claims


def test_blood_finalize_requires_fresh_review_feature_if_marked(monkeypatch: pytest.MonkeyPatch) -> None:
    features: list[object] = []
    monkeypatch.setattr(finalize, "ensure_resident_prerequisite", lambda _home: True)

    def resident_request(**kwargs: object) -> None:
        features.append(kwargs["required_features"])
        return None

    monkeypatch.setattr(finalize, "_resident_request", resident_request)
    request = {"evaluation": {"reasons": [{"code": "blood_update_resolution"}]}}
    assert finalize._call(request, Path("/synthetic")) is None
    assert features == [(finalize._FINALIZE_FEATURE, bridge._BLOOD_FRESH_FEATURE)]


@pytest.mark.parametrize("claim_saved_approval", [True, False])
def test_blood_fresh_preview_cannot_substitute_for_a_real_claim(
    monkeypatch: pytest.MonkeyPatch, claim_saved_approval: bool
) -> None:
    request = {
        "evaluation": {
            "policy_action": "require-reapproval",
            "reasons": [{"code": "blood_update_resolution"}],
            "packages": [],
        },
        "decision": {"action": "allow"},
    }
    monkeypatch.setattr(
        bridge, "_transport", lambda *_a, **_kw: _reply(reused=True, claim_disposition="consumed", claim=None)
    )
    evaluation = SimpleNamespace(policy_action="require-reapproval")
    if claim_saved_approval:
        with pytest.raises(bridge.NativePackagePolicyResolveError):
            bridge._call(request, Path("/synthetic"), evaluation=evaluation, claim_saved_approval=True)
    else:
        payload = bridge._call(request, Path("/synthetic"), evaluation=evaluation, claim_saved_approval=False)
        assert payload["reused"] is True and payload["claim"] is None
