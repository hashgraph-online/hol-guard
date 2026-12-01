"""Block on this site (BP-T064): the pick, the saved deny, and the live block."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard.approvals import apply_approval_resolution
from codex_plugin_scanner.guard.config import GuardConfig
from codex_plugin_scanner.guard.mcp_tool_calls import build_tool_call_artifact, build_tool_call_hash, evaluate_tool_call
from codex_plugin_scanner.guard.models import GuardApprovalRequest
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.store import GuardStore
from codex_plugin_scanner.guard.temporary_mcp_approvals import temporary_mcp_offer_hints

ORIGIN = "https://docs.example.test"


def _artifact():
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="npx",
        args=("-y", "chrome-devtools-mcp@a"),
        transport="stdio",
    )
    return build_tool_call_artifact(
        harness="codex",
        server_name="chrome-devtools",
        tool_name="new_page",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
        tool_schema={"type": "object", "properties": {"url": {"type": "string"}}},
    )


def _config(tmp_path) -> GuardConfig:
    return GuardConfig(guard_home=tmp_path / "guard-home", workspace=tmp_path / "workspace", mode="prompt")


def _navigate(tmp_path, store: GuardStore, url: str):
    artifact = _artifact()
    config = _config(tmp_path)
    arguments = {"url": url}
    return evaluate_tool_call(
        store=store,
        config=config,
        artifact=artifact,
        artifact_hash=build_tool_call_hash(artifact, arguments, workspace=config.workspace, config=config),
        arguments=arguments,
        claim_saved_approval=False,
    )


def _intent() -> dict[str, object]:
    identity = _artifact().metadata["mcp_server_identity"]
    assert isinstance(identity, dict)
    return {
        "intent": "browser.navigation",
        "target_origin": ORIGIN,
        "mcp_server_identity_hash": identity["identity_hash"],
        "mcp_server_name": "chrome-devtools",
        "risk_categories": ["browser_navigation", "browser_external_domain"],
    }


def _filed_request(store: GuardStore, request_id: str) -> None:
    artifact = _artifact()
    store.add_approval_request(
        GuardApprovalRequest(
            request_id=request_id,
            harness="codex",
            artifact_id=artifact.artifact_id,
            artifact_name=artifact.name,
            artifact_type="tool_call",
            artifact_hash="exact-hash",
            policy_action="review",
            recommended_scope="artifact",
            changed_fields=("runtime_browser_tool_call",),
            source_scope="project",
            config_path=".mcp.json",
            review_command=f"hol-guard approvals approve {request_id}",
            approval_url=f"http://127.0.0.1/approvals/{request_id}",
            browser_intent=_intent(),
        ),
        "2026-07-21T12:00:00+00:00",
    )


def test_the_card_offers_block_on_this_site_for_a_web_origin() -> None:
    no_origin = {"browser_intent": {"intent": "browser.inspect"}}
    hints = temporary_mcp_offer_hints([{"browser_intent": _intent()}, no_origin])

    deny = hints[0]["browser_site_deny"]
    assert deny["site"] == ORIGIN
    assert deny["site_group"] == "example.test"
    assert deny["allowed_targets"] == ["deny-site", "deny-site-group"]
    assert deny["allowed_durations"] == ["session", "always"]
    assert "browser_site_deny" not in hints[1]


def test_a_saved_site_deny_blocks_later_calls_on_that_site_only(tmp_path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _filed_request(store, "deny-request")

    result = apply_approval_resolution(
        store=store,
        request_id="deny-request",
        action="block",
        scope="artifact",
        workspace=None,
        reason="not this site",
        now="2026-07-21T12:01:00+00:00",
        mcp_grant_target="deny-site",
        mcp_grant_duration="always",
    )

    assert result["browser_site_deny"] == {"target": "deny-site", "duration": "always", "expires_at": None}
    blocked = _navigate(tmp_path, store, f"{ORIGIN}/guide")
    assert blocked.action == "block"
    assert blocked.source == "browser-site-deny"
    elsewhere = _navigate(tmp_path, store, "https://shop.example.test/cart")
    assert elsewhere.source != "browser-site-deny"


def test_a_site_deny_needs_a_block_choice(tmp_path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _filed_request(store, "deny-allow-request")

    with pytest.raises(ValueError, match="browser_site_deny_requires_artifact_block"):
        apply_approval_resolution(
            store=store,
            request_id="deny-allow-request",
            action="allow",
            scope="artifact",
            workspace=None,
            reason=None,
            now="2026-07-21T12:01:00+00:00",
            mcp_grant_target="deny-site",
            mcp_grant_duration="always",
        )

    stored = store.get_approval_request("deny-allow-request")
    assert stored is not None
    assert stored["status"] == "pending"
