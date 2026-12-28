"""Resident bridge for the ``package_policy_resolve`` op.

The resident owns the stored package policy override: whether a saved approval
is reused, a saved block is kept or the saved state is rejected, and the
resulting verdict rewrite. This module only hydrates the facts the resident
cannot read (the store lookup, the daemon fallback, the approval request row
and the synced-bundle rules), runs the single claim the resident asks for, and
strictly validates the reply. A missing, mismatched or malformed answer raises
:class:`NativePackagePolicyResolveError`; there is no Python fallback, so an
unavailable resident can never leave a saved approval applied.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

from .native_context import _resolve_digest_home
from .native_daemon_client import GuardSurfaceDaemonClient
from .native_package_approval_hash import _evaluation_view, _transport
from .native_package_evaluation_compose import NativePackageEvaluationComposeError, apply_package_evaluation_patch

_RESOLVE_FEATURE = "package-policy-resolve-v1"
_BLOOD_FRESH_FEATURE = "package-blood-fresh-review-v1"
_CLAIM_KINDS = frozenset({"daemon", "exact_cloud", "legacy_local", "store"})
_DISPOSITIONS = frozenset({"consumed", "retained"})
_SAVED_ACTIONS = frozenset({"allow", "block"})
_VERDICT_KEYS = ("decision", "risk_summary", "user_copy", "record_monitor_evidence")
# How many times one install reads a saved allow's authority, and the local
# claims that read it again when the revision moved. A daemon claim carries
# the daemon's own authority instead. Guard settles up to one Cloud Review job
# per drain worker plus the main worker's at once, and each sibling moves the
# revision twice (storing its allow, then its own install claiming it), so an
# install can need two reads per job.
_AUTHORITY_READS = 16
_REREAD_CLAIMS = frozenset({"exact_cloud", "legacy_local", "store"})


class NativePackagePolicyResolveError(NativePackageEvaluationComposeError):
    """No authoritative native stored-policy resolution was available."""


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _approval_request(store: Any, decision: Mapping[str, object]) -> dict[str, object] | None:
    request_id = decision.get("request_id")
    getter = getattr(store, "get_approval_request", None)
    if not isinstance(request_id, str) or not request_id or not callable(getter):
        return None
    try:
        row = getter(request_id)
    except Exception:
        return None
    return dict(row) if isinstance(row, dict) else None


def _bundle_rules(store: Any, decision: Mapping[str, object]) -> list[dict[str, object]] | None:
    """Synced-bundle rules owned by a package-family row, when a bundle validates."""

    owner = _text(decision.get("owner"))
    if (
        _text(decision.get("source")) != "policy-bundle"
        or _text(decision.get("artifact_id")) != "family:package-request"
        or owner is None
        or not callable(getattr(store, "get_sync_payload", None))
    ):
        return None
    from .synced_policy import validated_synced_policy_bundle

    bundle = validated_synced_policy_bundle(store)
    rules = bundle.get("rules") if isinstance(bundle, dict) else None
    if not isinstance(rules, list):
        return None
    return [dict(rule) for rule in rules if isinstance(rule, dict) and _text(rule.get("ruleId")) == owner]


def _hydrate(
    store: Any,
    *,
    artifact: Any,
    artifact_hash: str,
    policy_workspaces: tuple[str, ...],
    now: str,
    waited_request_ids: tuple[str, ...] = (),
) -> dict[str, object]:
    decision: dict[str, object] | None = None
    ignored_integrity: object = None
    for workspace in policy_workspaces:
        lookup = store.resolve_policy_decision_lookup(
            artifact.harness,
            artifact.artifact_id,
            artifact_hash,
            workspace,
            artifact.publisher,
            now,
            consume_one_shot=False,
        )
        found = lookup["decision"]
        ignored_integrity = lookup["ignored_local_integrity"]
        if isinstance(found, dict):
            decision = found
            break
        if ignored_integrity is not None:
            break
    authority = None
    if ignored_integrity is None and authority is None:
        # Only the install that waited on these requests names them. The
        # resident decides whether the exact Cloud allow it reads applies and
        # whether it outranks the row the ordinary lookup returned.
        for request_id in waited_request_ids:
            waited = store.peek_waited_exact_cloud_package_allow(
                request_id=request_id,
                artifact_id=artifact.artifact_id,
                artifact_hash=artifact_hash,
                now=now,
                ordinary_decision=decision,
            )
            if waited is not None:
                decision = waited
                break
    facts: dict[str, object] = {
        "ignored_integrity": ignored_integrity is not None,
        "daemon_authority": authority is not None,
        "authority": authority,
    }
    if decision is not None:
        facts["decision"] = decision
        request = _approval_request(store, decision)
        if request is not None:
            facts["approval_request"] = request
        rules = _bundle_rules(store, decision)
        if rules is not None:
            facts["bundle_rules"] = rules
    elif ignored_integrity is None:
        for workspace in policy_workspaces:
            reason, stored_hash = store.approval_reuse_diagnostic(
                artifact.harness, artifact.artifact_id, artifact_hash, workspace, artifact.publisher, now
            )
            if reason is not None:
                facts["diagnosed_reason"] = reason
                if stored_hash is not None:
                    facts["diagnosed_stored_hash"] = stored_hash
                break
    return facts


def _run_claim(kind: str, store: Any, decision: dict[str, object], authority: Any, now: str) -> bool:
    if kind == "daemon" and authority is not None:
        if isinstance(authority, Mapping):
            base_url = authority.get("base_url")
            auth_token = authority.get("auth_token")
            if isinstance(base_url, str) and isinstance(auth_token, str):
                authority = GuardSurfaceDaemonClient(base_url, auth_token)
        if not isinstance(authority, GuardSurfaceDaemonClient):
            return False
        try:
            return authority.claim_policy_decision({"decision": decision})
        except (OSError, RuntimeError, ValueError):
            return False
    if kind == "exact_cloud":
        return store.consume_waited_exact_cloud_package_allow(decision, now=now)
    if kind == "legacy_local":
        if not isinstance(decision.get("approval_id"), str):
            raise NativePackagePolicyResolveError("Native package policy claim invalid")
        return store.claim_approval_reuse_decision(decision, now=now, consume_local_once=True)
    if kind == "store":
        return store.claim_approval_reuse_decision(decision, now=now)
    raise NativePackagePolicyResolveError("Native package policy claim invalid")


def _authority_moved(refused: Mapping[str, object], fresh: object) -> bool:
    """Whether a fresh read offers the refused saved allow at a newer revision.

    Every allow stored or spent moves the shared approval authority revision,
    and a claim refuses a decision read at an older one. When a reviewer
    approves several requests at once, another request's allow can land
    between this install reading its saved allow and claiming it. Only then is
    the claim tried again, with the authority read at the new revision. The
    fresh read repeats the ordinary lookup, so a block saved in between still
    wins, and an allow already spent reads as nothing.
    """

    if not isinstance(fresh, Mapping):
        return False
    revision = fresh.get("_approval_authority_revision")
    if revision is None or revision == refused.get("_approval_authority_revision"):
        return False
    approval_id = refused.get("approval_id")
    if isinstance(approval_id, str) and approval_id:
        return fresh.get("approval_id") == approval_id
    decision_id = refused.get("decision_id")
    return decision_id is not None and fresh.get("decision_id") == decision_id


def _invalid() -> NativePackagePolicyResolveError:
    return NativePackagePolicyResolveError("Native package policy resolution invalid")


def _saved_action(request: Mapping[str, object]) -> str | None:
    decision = request.get("decision")
    if not isinstance(decision, Mapping):
        return None
    action = decision.get("action")
    return action if isinstance(action, str) and action in _SAVED_ACTIONS else None


def _stale_policy_bundle_family(request: Mapping[str, object]) -> bool:
    """A family row the resident leaves unchanged because the bundle dropped it.

    Mirrors ``is_stale_policy_bundle_family``. An empty patch is legitimate only
    for that row; every other saved allow or block must carry a verdict rewrite.
    """

    decision = request.get("decision")
    if not isinstance(decision, Mapping):
        return False
    if (
        _text(decision.get("source")) != "policy-bundle"
        or _text(decision.get("artifact_id")) != "family:package-request"
        or decision.get("artifact_hash") is not None
        or _text(decision.get("scope")) not in {"harness", "global"}
        or _text(decision.get("owner")) is None
    ):
        return False
    rules = request.get("bundle_rules")
    if not isinstance(rules, list):
        return False
    owner = _text(decision.get("owner"))
    matching = [rule for rule in rules if isinstance(rule, Mapping) and _text(rule.get("ruleId")) == owner]
    if not matching:
        return True
    from .policy_bundle_decisions import policy_bundle_rule_saved_decision_families

    try:
        return all("package-request" not in policy_bundle_rule_saved_decision_families(dict(rule)) for rule in matching)
    except Exception:
        return False


def _blood_fresh_review_required(view: object) -> bool:
    """The native marker can only restrict reuse; it never grants approval."""
    if not isinstance(view, Mapping):
        return False
    reasons = view.get("reasons")
    return isinstance(reasons, (list, tuple)) and any(
        isinstance(reason, Mapping) and reason.get("code") == "blood_update_resolution" for reason in reasons
    )


def _blood_update_artifact(artifact: Any) -> bool:
    metadata = getattr(artifact, "metadata", None)
    if not isinstance(metadata, Mapping):
        return False
    notes = metadata.get("notes")
    return (
        metadata.get("package_manager") == "blood"
        and metadata.get("intent_kind") == "sync"
        and isinstance(notes, (list, tuple))
        and "blood pkg update" in notes
    )


def _call(
    request: dict[str, object],
    guard_home: Path,
    *,
    evaluation: Any,
    claim_saved_approval: bool,
) -> dict[str, Any]:
    payload = _transport(
        dict(request),
        guard_home,
        operation="package_policy_resolve",
        feature=(_BLOOD_FRESH_FEATURE if _blood_fresh_review_required(request.get("evaluation")) else _RESOLVE_FEATURE),
        error=NativePackagePolicyResolveError,
    )
    patch = payload.get("patch")
    claim = payload.get("claim")
    disposition = payload.get("claim_disposition")
    reused = payload.get("reused")
    decision = payload.get("decision")
    authority = payload.get("authority")
    if (
        set(payload) != {"patch", "claim", "claim_disposition", "reused", "decision", "authority"}
        or not isinstance(reused, bool)
        or not isinstance(patch, dict)
        or (claim is not None and claim not in _CLAIM_KINDS)
        or (disposition is not None and disposition not in _DISPOSITIONS)
        or (decision is not None and not isinstance(decision, dict))
        or (authority is not None and not isinstance(authority, dict))
    ):
        raise _invalid()
    if claim is not None and not claim_saved_approval:
        raise _invalid()
    if (
        _blood_fresh_review_required(request.get("evaluation"))
        and reused
        and (disposition != "consumed" or (claim_saved_approval and claim is None))
    ):
        raise _invalid()
    if request.get("claim_succeeded") is False and reused:
        raise _invalid()
    effective = patch.get("policy_action", getattr(evaluation, "policy_action", None))
    if reused:
        if effective != "allow" or any(key not in patch for key in _VERDICT_KEYS):
            raise _invalid()
    elif patch.get("policy_action") == "allow":
        raise _invalid()
    saved = _saved_action(request)
    stale = saved is not None and _stale_policy_bundle_family(request)
    verdict_missing = any(key not in patch for key in _VERDICT_KEYS)
    # A saved block is always rewritten, except a stale bundle family row.
    # A saved allow may only change its reason when the action stays put;
    # an action change is a verdict rewrite and must carry the copy fields.
    # A rejected reuse whose action already matches the evaluation patches
    # reasons only, so those replies stay valid.
    if saved == "block" and not stale and (effective != "block" or verdict_missing):
        raise _invalid()
    if saved == "allow" and not stale:
        action_changed = "policy_action" in patch and patch.get("policy_action") != getattr(
            evaluation, "policy_action", None
        )
        if not patch or (action_changed and verdict_missing):
            raise _invalid()
    return payload


def native_resolve_stored_package_policy(
    evaluation: Any,
    *,
    store: Any,
    artifact: Any,
    artifact_hash: str,
    workspace_dir: Path,
    now: str,
    policy_workspaces: tuple[str, ...],
    current_action: object | None,
    claim_saved_approval: bool,
    waited_request_ids: tuple[str, ...] = (),
) -> tuple[Any, str | None, dict[str, object] | None]:
    """Return the resolved evaluation, claim disposition and the reused saved decision."""

    if _blood_update_artifact(artifact) and not _blood_fresh_review_required(
        _evaluation_view(evaluation, fields=("reasons",))
    ):
        raise NativePackagePolicyResolveError("Native Blood update review marker unavailable")

    def hydrate() -> dict[str, object]:
        return _hydrate(
            store,
            artifact=artifact,
            artifact_hash=artifact_hash,
            policy_workspaces=policy_workspaces,
            now=now,
            waited_request_ids=waited_request_ids,
        )

    facts = hydrate()
    guard_home = _resolve_digest_home(Path(store.guard_home) if getattr(store, "guard_home", None) else None)
    reads = 1
    while True:
        authority = facts.pop("authority")
        decision = facts.get("decision")
        nothing_saved = decision is None and not facts["ignored_integrity"] and "diagnosed_reason" not in facts
        if nothing_saved and current_action is None:
            return evaluation, None, None
        request: dict[str, object] = {
            "evaluation": _evaluation_view(evaluation, fields=("policy_action", "reasons", "packages")),
            "harness": artifact.harness,
            "artifact_id": artifact.artifact_id,
            "artifact_hash": artifact_hash,
            "workspace_dir": str(workspace_dir),
            "policy_workspaces": list(policy_workspaces),
            "claim_saved_approval": claim_saved_approval,
            **facts,
        }
        if artifact.publisher is not None:
            request["publisher"] = artifact.publisher
        if current_action is not None:
            request["current_action"] = current_action
        payload = _call(request, guard_home, evaluation=evaluation, claim_saved_approval=claim_saved_approval)
        if isinstance(payload.get("authority"), dict):
            authority = dict(payload["authority"])
            request["daemon_authority"] = True
        if isinstance(payload.get("decision"), dict):
            daemon_lookup = request.get("decision") is None and request.get("ignored_integrity") is True
            daemon_decision: dict[str, object] | None = None
            if daemon_lookup or decision is None:
                daemon_decision = dict(payload["decision"])
                decision = daemon_decision
                request["decision"] = daemon_decision
            if daemon_lookup:
                # The first resident call only discovers the daemon row. Rebuild
                # the store-bound facts before asking Rust to classify reuse so
                # daemon decisions follow the same freshness and bundle rules.
                request["ignored_integrity"] = False
                assert daemon_decision is not None
                approval_request = _approval_request(store, daemon_decision)
                if approval_request is not None:
                    request["approval_request"] = approval_request
                rules = _bundle_rules(store, daemon_decision)
                if rules is not None:
                    request["bundle_rules"] = rules
                payload = _call(
                    request,
                    guard_home,
                    evaluation=evaluation,
                    claim_saved_approval=claim_saved_approval,
                )
        claim = payload["claim"]
        if claim is None:
            break
        if not isinstance(decision, dict):
            raise NativePackagePolicyResolveError("Native package policy claim invalid")
        if _run_claim(claim, store, decision, authority, now):
            break
        fresh = hydrate() if claim in _REREAD_CLAIMS and reads < _AUTHORITY_READS else None
        if fresh is None or not _authority_moved(decision, fresh.get("decision")):
            request["claim_succeeded"] = False
            payload = _call(
                request,
                guard_home,
                evaluation=evaluation,
                claim_saved_approval=claim_saved_approval,
            )
            break
        facts = fresh
        reads += 1
    resolved = apply_package_evaluation_patch(evaluation, payload["patch"])
    if payload["reused"] and not isinstance(decision, dict):
        raise NativePackagePolicyResolveError("Native package policy resolution invalid")
    reused_decision = cast(dict[str, object], decision) if payload["reused"] else None
    return resolved, cast("str | None", payload["claim_disposition"]), reused_decision
