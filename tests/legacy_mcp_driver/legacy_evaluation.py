"""Operation-scoped MCP evaluation; the native resident owns the decision.

Rust composes current floors, provider/account review, temporary choices,
saved reuse, claim disposition, and fresh post-claim authority. This adapter
only runs the effects Rust names (see ``native_mcp_tool_policy``) and presents
the answer as a ``ToolCallDecision``. It never recomputes or overrides it.
"""

from __future__ import annotations

from collections.abc import Mapping, MutableMapping
from typing import TYPE_CHECKING, Any

from .legacy_policy import FreshAuthorityProvider, native_evaluate_tool_call

if TYPE_CHECKING:
    from codex_plugin_scanner.guard.config import GuardConfig
    from codex_plugin_scanner.guard.models import GuardArtifact
    from codex_plugin_scanner.guard.store import GuardStore

    from .legacy_tool_calls import ToolCallDecision


def legacy_evaluate_tool_call(
    *,
    store: GuardStore,
    config: GuardConfig,
    artifact: GuardArtifact,
    artifact_hash: str,
    arguments: object,
    claim_saved_approval: bool = True,
    fresh_authority_provider: FreshAuthorityProvider | None = None,
    proxy_input: Mapping[str, object] | None = None,
    proxy_out: MutableMapping[str, Any] | None = None,
) -> ToolCallDecision:
    """Evaluate one call.

    With ``proxy_input`` the resident also answers the saved-allow gate and the
    route for the decision in the same call and the verdict lands in
    ``proxy_out["proxy"]``.
    """
    from .legacy_tool_calls import ToolCallAuthority, ToolCallDecision

    result = native_evaluate_tool_call(
        store=store,
        config=config,
        artifact=artifact,
        artifact_hash=artifact_hash,
        arguments=arguments,
        claim_saved_approval=claim_saved_approval,
        fresh_authority_provider=fresh_authority_provider,
        proxy_input=proxy_input,
    )
    if proxy_out is not None:
        proxy_out["proxy"] = result.proxy
    payload = result.payload
    authority = None
    if result.authority is not None and payload["post_claim_authority"] == "fresh":
        fresh_config, fresh_artifact, fresh_hash, fresh_arguments = result.authority
        authority = ToolCallAuthority(
            config=fresh_config,
            artifact=fresh_artifact,
            artifact_hash=fresh_hash,
            arguments=fresh_arguments,
        )
    return ToolCallDecision(
        action=payload["action"],
        source=payload["source"],
        signals=tuple(payload["signals"]),
        summary=payload["summary"],
        risk_categories=tuple(payload["risk_categories"]),
        normalization_reason_code=payload["normalization_reason_code"],
        original_action=payload["original_action"],
        approval_reuse_status=payload["approval_reuse_status"],
        approval_reuse_reason_code=payload["approval_reuse_reason_code"],
        current_action=payload["current_action"],
        saved_action=payload["saved_action"],
        pending_approval_reuse_decision=payload["pending_approval_reuse_decision"],
        approval_reuse_claim_disposition=payload["approval_reuse_claim_disposition"],
        post_claim_revalidated=payload["post_claim_revalidated"],
        post_claim_authority=authority,
        policy_action=payload["policy_action"],
        connector_setup=payload.get("connector_setup"),
        effect_class=payload.get("effect_class"),
    )


# Historical test-driver names; no production import uses these aliases.
evaluate_tool_call = legacy_evaluate_tool_call
