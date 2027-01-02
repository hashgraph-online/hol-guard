"""Contribution schema and catalog wiring for MCP server extensions."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import _normalized_tool_name, validate_mcp_contribution
from tests import mcp_contribution_loader as mcp_loader
from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_artifact
from tests.mcp_contribution_loader import load_mcp_contribution_payloads

from .mcp_contribution_client import mcp_tool_state
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer

_FILESYSTEM = Path(__file__).resolve().parents[1] / "contributions/mcp-servers/mcp.filesystem.json"
_TETHER = _FILESYSTEM.with_name("mcp.tether.json")
_AGENTIC_LINKEDIN = _FILESYSTEM.with_name("mcp.agentic-linkedin.json")
_DEV_MCP = _FILESYSTEM.with_name("mcp.dev-mcp.json")
_REI_SKILLS = _FILESYSTEM.with_name("mcp.rei-skills.json")
_WEBCRAWL = _FILESYSTEM.with_name("mcp.webcrawl.json")
_LIENZO_UI = _FILESYSTEM.with_name("mcp.lienzo-ui.json")
_KRUSCH_SKYLIGHT = _FILESYSTEM.with_name("mcp.krusch-skylight.json")
_NJC_CHAIN_READS = _FILESYSTEM.with_name("mcp.njc-chain-reads.json")
_LIENZO_UI = _FILESYSTEM.with_name("mcp.lienzo-ui.json")
_NJC_CHAIN_READS_URL = "https://njc-tx-explain.departmentofjazz.workers.dev/mcp"


def _filesystem_payload() -> dict[str, object]:
    payload = json.loads(_FILESYSTEM.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _tether_payload() -> dict[str, object]:
    """Read the authored Tether manifest so missing tools cannot hide behind fallback defaults."""
    payload = json.loads(_TETHER.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _agentic_linkedin_payload() -> dict[str, object]:
    payload = json.loads(_AGENTIC_LINKEDIN.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _dev_mcp_payload() -> dict[str, object]:
    payload = json.loads(_DEV_MCP.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _njc_chain_reads_payload() -> dict[str, object]:
    payload = json.loads(_NJC_CHAIN_READS.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _krusch_skylight_payload() -> dict[str, object]:
    payload = json.loads(_KRUSCH_SKYLIGHT.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _lienzo_ui_payload() -> dict[str, object]:
    payload = json.loads(_LIENZO_UI.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _rei_skills_payload() -> dict[str, object]:
    payload = json.loads(_REI_SKILLS.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _webcrawl_payload() -> dict[str, object]:
    payload = json.loads(_WEBCRAWL.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def test_webcrawl_launch_package_is_version_pinned() -> None:
    """Keep the reviewed webcrawl launch on the exact npm version."""
    payload = _webcrawl_payload()
    validate_mcp_contribution(payload, filename=_WEBCRAWL.name)
    assert payload["id"] == "mcp.webcrawl"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "npx",
        "package": "@webcrawl/mcp@1.4.5",
    }


def test_video_delta_reader_requires_local_admin_opt_in() -> None:
    identity = build_mcp_server_identity(
        config_path=".mcp.json", command="npx", args=("-y", "vdr-mcp"), transport="stdio"
    )
    catalog_id = "command.mcp-video-delta-reader"
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    for tool in ("video_inspect", "video_index", "future_tool"):
        artifact = build_tool_call_artifact(
            harness="codex",
            server_name="video-delta-reader",
            tool_name=tool,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )
        assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
        assert apply_contributed_mcp_decision(cloud, artifact, "allow") is None
        decision = apply_contributed_mcp_decision(local, artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")


def test_open_memex_writes_require_review_only_after_local_enablement() -> None:
    identity = build_mcp_server_identity(
        config_path=".mcp.json", command="npx", args=("-y", "open-memex"), transport="stdio"
    )
    catalog_id = "command.mcp-open-memex"
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    for tool in ("memory_add", "memory_workingstate", "memory_useful", "memory_propose", "memory_search"):
        artifact = build_tool_call_artifact(
            harness="codex",
            server_name="open-memex",
            tool_name=tool,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )
        assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
        assert apply_contributed_mcp_decision(cloud, artifact, "allow") is None
        decision = apply_contributed_mcp_decision(local, artifact, "allow")
        if tool == "memory_search":
            assert decision is None
        else:
            assert decision is not None
            assert decision[:2] == ("review", "catalog-mcp-extension")


def test_cursormesh_tab_group_release_requires_review_after_local_opt_in() -> None:
    path = _FILESYSTEM.with_name("mcp.cursormesh.json")
    payload = json.loads(path.read_text(encoding="utf-8"))
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="npx",
        args=("-y", payload["launch"]["package"]),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="cursormesh",
        tool_name="release_cursor",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    catalog_id = "command.mcp-cursormesh"
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, artifact, "allow") is None
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


def test_webcrawl_unlisted_tools_require_review_once_locally_enabled() -> None:
    payload = _webcrawl_payload()
    assert mcp_tool_state(payload, "web_monitor") == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"
    assert mcp_tool_state(payload, "web_parse_status") == "inherit"

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="npx",
        args=("-y", "@webcrawl/mcp@1.4.5"),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="webcrawl",
        tool_name="unlisted_future_tool",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    catalog_id = "command.mcp-webcrawl"
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, artifact, "allow") is None
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


def test_dataranger_remote_warehouse_and_unlisted_tools_require_review() -> None:
    manifest = _FILESYSTEM.with_name("mcp.dataranger.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)

    assert "configured credentials" in payload["description"]
    assert "remote warehouse" in payload["description"]
    assert payload["riskClasses"] == [
        "external-network-read",
        "external-database-read",
        "local-file-write",
        "local-data-access",
    ]
    assert mcp_tool_state(payload, "patrol_snowflake") == "review"
    assert mcp_tool_state(payload, "patrol_dbt") == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_rei_skills_launch_package_is_version_pinned() -> None:
    """Keep the reviewed rei-skills launch on the exact npm version."""
    payload = _rei_skills_payload()
    validate_mcp_contribution(payload, filename=_REI_SKILLS.name)
    assert payload["id"] == "mcp.rei-skills"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "npx",
        "package": "rei-skills@6.2.0",
    }


def test_rei_skills_tool_defaults_preserve_review_boundary() -> None:
    payload = _rei_skills_payload()
    defaults = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert defaults == {
        "rei_recommend_skills": "inherit",
        "rei_search_skills": "inherit",
        "rei_get_skill": "inherit",
        "rei_get_workflow": "inherit",
        "rei_list_bundles": "inherit",
        "rei_compile_skill": "inherit",
        "rei_list_ai_targets": "inherit",
        "rei_install_skill": "review",
        "other": "review",
    }
    assert mcp_tool_state(payload, "unlisted_tool") == "review"


def test_lienzo_ui_launch_package_is_version_pinned() -> None:
    """Keep the reviewed Lienzo UI launch on the exact npm release."""
    payload = json.loads(_LIENZO_UI.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=_LIENZO_UI.name)
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "npx",
        "package": "lienzo-ui-mcp@1.7.4",
    }


def test_lienzo_ui_export_and_its_hidden_alias_require_review() -> None:
    """The server accepts exportar_unity for export_unity; both names must stay review-gated."""
    payload = json.loads(_LIENZO_UI.read_text(encoding="utf-8"))
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    for name in ("export_unity", "exportar_unity"):
        assert declared[name] == "review"
        assert mcp_tool_state(payload, name) == "review"
    assert mcp_tool_state(payload, "lienzo_info") == "allow"


def test_tether_contribution_is_external_opt_in() -> None:
    """Keep Tether bound to its published package and explicit local opt-in."""
    payload = _tether_payload()
    validate_mcp_contribution(payload, filename=_TETHER.name)
    assert payload["id"] == "mcp.tether"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {"kind": "package-launcher", "command": "uvx", "package": "tether-memory"}


def test_agentic_linkedin_launch_package_is_version_pinned() -> None:
    """Keep the reviewed agentic-linkedin launch on the exact npm version."""
    payload = _agentic_linkedin_payload()
    validate_mcp_contribution(payload, filename=_AGENTIC_LINKEDIN.name)
    assert payload["id"] == "mcp.agentic-linkedin"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "npx",
        "package": "agentic-linkedin@0.1.0",
    }


def test_agentic_linkedin_private_reads_require_review() -> None:
    payload = _agentic_linkedin_payload()
    defaults = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert defaults["get_posts"] == "review"
    assert defaults["get_voice_profile"] == "review"
    assert mcp_tool_state(payload, "get_posts") == "review"
    assert mcp_tool_state(payload, "get_voice_profile") == "review"


def test_agentic_linkedin_stays_inert_until_local_admin_enable() -> None:
    """Keep LinkedIn tools inert until a local admin enables the external catalog entry."""
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="npx",
        args=("-y", "agentic-linkedin@0.1.0"),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="agentic-linkedin",
        tool_name="get_posts",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    catalog_id = "command.mcp-agentic-linkedin"
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    assert (
        apply_contributed_mcp_decision(
            _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),)),
            artifact,
            "allow",
        )
        is None
    )
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


def test_tether_declares_every_memory_tool_with_inherited_policy() -> None:
    """Require all four memory verbs before checking their inherited states."""
    payload = _tether_payload()
    tools = payload.get("tools")
    assert isinstance(tools, list)
    declared = {item["name"]: item["state"] for item in tools}
    required = {"remember", "recall", "link", "forget"}
    assert required <= declared.keys()
    for tool_name in required:
        assert declared[tool_name] == "inherit"
        assert mcp_tool_state(payload, tool_name) == "inherit"


def test_tether_unknown_tool_inherits_policy() -> None:
    """Check the fallback independently of the required memory-tool declarations."""
    payload = _tether_payload()
    tools = payload.get("tools")
    assert isinstance(tools, list)
    declared = {item["name"]: item["state"] for item in tools}
    assert declared["other"] == "inherit"
    assert "unknown_tool" not in declared
    assert mcp_tool_state(payload, "unknown_tool") == "inherit"


def test_dev_mcp_contribution_is_external_opt_in() -> None:
    """Keep dev-mcp pinned to its publisher repository and explicitly opt-in."""
    payload = _dev_mcp_payload()
    validate_mcp_contribution(payload, filename=_DEV_MCP.name)
    assert payload["id"] == "mcp.dev-mcp"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "uvx",
        "package": "git+https://github.com/pranjal2410719/dev-mcp.git@0e842cfc6c60d62cbe517b198db0df9a9024e8cb",
    }


def test_dev_mcp_sensitive_tools_require_review() -> None:
    """Keep execution, filesystem, Git, and project-state mutations review-gated."""
    payload = _dev_mcp_payload()
    tools = payload.get("tools")
    assert isinstance(tools, list)
    declared = {item["name"]: item["state"] for item in tools}
    review_tools = {
        "run_command",
        "desktop_action",
        "desktop_click",
        "desktop_type",
        "desktop_press",
        "desktop_scroll",
        "desktop_launch",
        "desktop_close_app",
        "desktop_focus_window",
        "desktop_clipboard",
        "desktop_screenshot",
        "delete_path",
        "delete_recursive",
        "reset_project_brain",
        "reset_context",
        "write_file",
        "edit_file",
        "batch_replace",
        "create_directory",
        "git_add",
        "git_commit",
        "git_create_branch",
        "install_git_hooks",
        "commit_changes",
        "adopt_existing_project",
        "bootstrap_project",
        "create_project_workspace",
        "archive_project_brain",
        "init_context",
        "update_context",
        "update_prd",
        "add_to_context_list",
        "remove_context_item",
        "add_key_file",
        "add_decision",
        "get_context",
        "generate_handoff",
        "create_task",
        "set_phase",
        "update_task",
        "complete_task",
        "complete_phase",
        "next_phase",
        "add_milestone",
        "add_task",
        "end_session",
        "extract_requirements",
        "sync_workspace",
        "export_context_markdown",
    }
    assert review_tools <= declared.keys()
    for tool_name in review_tools:
        assert declared[tool_name] == "review"
        assert mcp_tool_state(payload, tool_name) == "review"


def test_dev_mcp_unlisted_tools_default_to_review() -> None:
    """Keep future/unlisted dev-mcp tools on the conservative review fallback."""
    payload = _dev_mcp_payload()
    tools = payload.get("tools")
    assert isinstance(tools, list)
    declared = {item["name"]: item["state"] for item in tools}
    assert declared["other"] == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_njc_chain_reads_contribution_is_external_opt_in_remote() -> None:
    """Keep the hosted chain-reads server external, opt-in and bound to its HTTPS endpoint."""
    payload = _njc_chain_reads_payload()
    validate_mcp_contribution(payload, filename=_NJC_CHAIN_READS.name)
    assert payload["id"] == "mcp.njc-chain-reads"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "remote-http",
        "url": "https://njc-tx-explain.departmentofjazz.workers.dev/mcp",
        "serverNames": ["njc-chain-reads", "rh-tx-explain"],
    }


def test_krusch_skylight_local_writes_require_review() -> None:
    """Keep tools that can write local state review-gated even when they look like reads."""
    payload = _krusch_skylight_payload()
    validate_mcp_contribution(payload, filename=_KRUSCH_SKYLIGHT.name)
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert payload["launch"] == {"kind": "direct-command", "command": "krusch-skylight-mcp"}
    for tool_name in ("skylight_status", "skylight_list_events", "skylight_pull_chores", "skylight_list_meals"):
        assert declared[tool_name] == "review"
        assert mcp_tool_state(payload, tool_name) == "review"


def test_lienzo_ui_stays_inert_until_local_admin_enable() -> None:
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="npx",
        args=("-y", "lienzo-ui-mcp@1.7.4"),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="lienzo-ui",
        tool_name="exportar_unity",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, "command.mcp-lienzo-ui", ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


def test_njc_chain_reads_paid_tools_require_review() -> None:
    """Paid reads settle an attached x402 payment from the caller's wallet, so they stay review-gated."""
    payload = _njc_chain_reads_payload()
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    free = {"explain_transaction", "who_controls_agent", "jobs_board"}
    paid = {
        "money_trail",
        "line_read",
        "transfer_read",
        "sol_trail",
        "base_trail",
        "halt_check",
        "usdg_ledger",
        "wallet_handover",
        "poison_check",
        "income_read",
    }
    assert "allow" not in declared.values()
    for tool_name in free:
        assert declared[tool_name] == "inherit"
        assert mcp_tool_state(payload, tool_name) == "inherit"
    for tool_name in paid:
        assert declared[tool_name] == "review"
        assert mcp_tool_state(payload, tool_name) == "review"


def test_njc_chain_reads_unlisted_tools_default_to_review() -> None:
    """Keep future chain-read tools on the conservative review fallback."""
    payload = _njc_chain_reads_payload()
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert declared["other"] == "review"
    normalized_declared = {_normalized_tool_name(name) for name in declared}
    assert _normalized_tool_name("unlisted_future_tool") not in normalized_declared
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_flop_miner_doctor_requires_local_admin_opt_in() -> None:
    path = _FILESYSTEM.with_name("mcp.flop-miner-doctor.json")
    launch = json.loads(path.read_text(encoding="utf-8"))["launch"]
    identity = build_mcp_server_identity(
        config_path=".mcp.json", command=launch["url"], args=(), transport="http"
    )
    catalog_id = "command.mcp-flop-miner-doctor"
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    for tool in ("pick_best_flop_miner", "get_network_oracle", "future_tool"):
        artifact = build_tool_call_artifact(
            harness="codex",
            server_name="flop-miner-doctor",
            tool_name=tool,
            source_scope="project",
            config_path=".mcp.json",
            transport="http",
            server_identity=identity,
        )
        assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
        assert apply_contributed_mcp_decision(cloud, artifact, "allow") is None
        decision = apply_contributed_mcp_decision(local, artifact, "allow")
        if tool == "get_network_oracle":
            assert decision is None
            continue
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")


def test_njc_chain_reads_stays_inert_until_local_admin_enable() -> None:
    """Keep the paid remote tool inert until the external catalog entry is enabled locally."""
    identity = build_mcp_server_identity(
        config_path=".mcp.json", command=_NJC_CHAIN_READS_URL, args=(), transport="http"
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="njc-chain-reads",
        tool_name="money_trail",
        source_scope="project",
        config_path=".mcp.json",
        transport="http",
        server_identity=identity,
    )
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    enabled = _AuthorityStore(
        (_layer(ControlLayerKind.LOCAL_ADMIN, "command.mcp-njc-chain-reads", ControlState.ENABLED),)
    )
    decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


def test_aadi_portfolio_requires_local_admin_opt_in() -> None:
    """Keep portfolio tools inert until locally enabled and keep them on review."""
    contribution = Path("contributions/mcp-servers/mcp.aadi-portfolio.json")
    payload = json.loads((Path(__file__).resolve().parents[1] / contribution).read_text(encoding="utf-8"))
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    identity = build_mcp_server_identity(
        config_path=".mcp.json", command=payload["launch"]["url"], args=(), transport="http"
    )
    catalog_id = "command.mcp-aadi-portfolio"
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))

    for tool_name in ("get_profile", "get_project", "match_skills", "get_improvements", "future_tool"):
        artifact = build_tool_call_artifact(
            harness="codex",
            server_name="aadi-portfolio",
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport="http",
            server_identity=identity,
        )
        assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
        assert apply_contributed_mcp_decision(cloud_only, artifact, "allow") is None
        assert apply_contributed_mcp_decision(enabled, artifact, "block") is None
        decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")


def test_filesystem_contribution_cannot_self_declare_trusted_library() -> None:
    payload = _filesystem_payload()
    payload["trustClass"] = "trusted-library"
    with pytest.raises(ValueError, match="schema"):
        validate_mcp_contribution(payload, filename="evil.json")


def test_mcp_contribution_rejects_svg_ref_icons() -> None:
    payload = _filesystem_payload()
    payload["icon"] = {"kind": "svg-ref", "name": "untrusted-symbol"}
    with pytest.raises(ValueError, match="schema"):
        validate_mcp_contribution(payload, filename="svg.json")


def test_mcp_contribution_requires_safer_alternatives() -> None:
    payload = _filesystem_payload()
    del payload["saferAlternatives"]
    with pytest.raises(ValueError, match="schema"):
        validate_mcp_contribution(payload, filename="safer.json")


def test_mcp_contribution_rejects_whitespace_aliased_tool_names() -> None:
    payload = _filesystem_payload()
    payload["tools"] = [
        {"name": " read_file", "state": "allow"},
        {"name": "read_file ", "state": "block"},
        {"name": "other", "state": "inherit"},
    ]
    with pytest.raises(ValueError, match="duplicate"):
        validate_mcp_contribution(payload, filename="dup.json")


def test_mcp_contribution_rejects_unknown_icon() -> None:
    payload = _filesystem_payload()
    payload["icon"] = {"kind": "react-icon", "name": "NotAnAllowlistedIcon"}
    with pytest.raises(ValueError, match="allowlisted"):
        validate_mcp_contribution(payload, filename="icon.json")


def test_duplicate_launch_packages_are_rejected(tmp_path: Path) -> None:
    first = _filesystem_payload()
    second = _filesystem_payload()
    second["id"] = "mcp.filesystem-dup"
    directory = tmp_path / "mcp-servers"
    directory.mkdir()
    (directory / "mcp.filesystem.json").write_text(json.dumps(first), encoding="utf-8")
    (directory / "mcp.filesystem-dup.json").write_text(json.dumps(second), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate MCP launch package"):
        load_mcp_contribution_payloads(directory)


def test_frozen_mcp_payloads_fail_closed_without_package_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)

    def missing_package(_name: str) -> object:
        raise ModuleNotFoundError("missing packaged MCP servers")

    monkeypatch.setattr(mcp_loader.resources, "files", missing_package)
    with pytest.raises(FileNotFoundError, match="contributions"):
        mcp_loader._load_packaged_payloads()


def test_apple_docs_only_inherits_policy_for_tools_in_the_pinned_release() -> None:
    manifest = _FILESYSTEM.with_name("mcp.apple-docs-2.0-mcp.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "npx",
        "package": "apple-docs-2.0-mcp@3.0.0",
    }
    assert {tool["name"]: tool["state"] for tool in payload["tools"]} == {
        "search_apple_docs": "inherit",
        "get_apple_doc_content": "inherit",
        "list_technologies": "inherit",
        "search_docs_map": "inherit",
        "list_wwdc_videos": "inherit",
        "search_wwdc_content": "inherit",
        "get_wwdc_video": "inherit",
        "other": "review",
    }

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="npx",
        args=("-y", "apple-docs-2.0-mcp@3.0.0"),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="apple-docs-2.0-mcp",
        tool_name="search_framework_symbols",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    catalog_id = "command.mcp-apple-docs-2.0-mcp"
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, artifact, "allow") is None
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


def test_cae_lanes_plate_tools_and_unlisted_tools() -> None:
    """Generating a command keeps host policy. Reading study results or invoking other tools needs review."""
    manifest = _FILESYSTEM.with_name("mcp.cae-lanes.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {"kind": "direct-command", "command": "cae-lanes-mcp"}
    assert {tool["name"]: tool["state"] for tool in payload["tools"]} == {
        "plate_cmd": "inherit",
        "plate_check": "review",
        "other": "review",
    }
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_cae_lanes_result_access_requires_local_opt_in_for_review() -> None:
    identity = build_mcp_server_identity(config_path=".mcp.json", command="cae-lanes-mcp", args=(), transport="stdio")

    def call(tool_name: str):
        return build_tool_call_artifact(
            harness="codex",
            server_name="cae-lanes",
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )

    catalog_id = "command.mcp-cae-lanes"
    check = call("plate_check")
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    disabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.DISABLED),))
    for store in (_AuthorityStore(), cloud, disabled):
        assert apply_contributed_mcp_decision(store, check, "allow") is None

    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    for tool in (check, call("unlisted_future_tool")):
        decision = apply_contributed_mcp_decision(local, tool, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")
    assert apply_contributed_mcp_decision(local, call("plate_cmd"), "allow") is None
    assert apply_contributed_mcp_decision(local, check, "block") is None


def test_cairnmind_contribution_is_external_opt_in_and_gates_stateful_tools() -> None:
    """Keep Cairnmind external, opt-in, direct-command, and review-gated for writes and unlisted tools."""
    manifest = _FILESYSTEM.with_name("mcp.cairnmind.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.cairnmind"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {"kind": "direct-command", "command": "cairnmind"}
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert "allow" not in declared.values()
    assert declared == {
        "ask": "inherit",
        "next_task": "inherit",
        "check_status": "inherit",
        "resume_context": "review",
        "ack_resume": "review",
        "remember": "review",
        "checkpoint": "review",
        "save_plan": "review",
        "other": "review",
    }
    assert mcp_tool_state(payload, "remember") == "review"
    assert mcp_tool_state(payload, "save_plan") == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_taskcarry_receipt_requires_local_enablement() -> None:
    """Reading a worker message writes a receipt. Only local enablement adds review."""
    identity = build_mcp_server_identity(config_path=".mcp.json", command="taskcarry", args=("mcp",), transport="stdio")
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="taskcarry",
        tool_name="taskcarry_worker_read",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    catalog_id = "command.mcp-taskcarry"
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud, artifact, "allow") is None
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(local, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")
    assert apply_contributed_mcp_decision(local, artifact, "block") is None


def test_devscriptor_review_defaults_require_local_admin_enable() -> None:
    """Apply authored review defaults only with local enablement."""
    catalog_id = "command.mcp-devscriptor"
    identity = build_mcp_server_identity(
        config_path=".mcp.json", command="devscriptor", args=("mcp",), transport="stdio"
    )
    inactive = (
        _AuthorityStore(),
        _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),)),
        _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.DISABLED),)),
    )
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))

    def tool_artifact(tool_name: str):
        return build_tool_call_artifact(
            harness="codex",
            server_name="devscriptor",
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )

    for tool_name in (
        "scan_codebase",
        "start_analysis",
        "cleanup_old_jobs",
        "cancel_analysis",
        "add_context_note",
        "start_watching",
        "stop_watching",
        "start_server",
        "stop_server",
        "restart_server",
        "format_document",
        "get_range_format",
        "rename_symbol",
        "prune_context",
        "lsp_arch_setup",
        "generate_embeddings",
    ):
        artifact = tool_artifact(tool_name)
        for authority in inactive:
            assert apply_contributed_mcp_decision(authority, artifact, "allow") is None
        decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")
        assert apply_contributed_mcp_decision(enabled, artifact, "block") is None

    for tool_name in ("semantic_search", "get_hover", "get_watch_status", "future_tool"):
        assert apply_contributed_mcp_decision(enabled, tool_artifact(tool_name), "allow") is None


def test_cairnmind_stays_inert_until_local_admin_enable() -> None:
    """Keep Cairnmind direct-command defaults inert until a local administrator enables the catalog entry."""
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="/usr/local/bin/cairnmind",
        args=("mcp", "--client", "external", "--project", "/workspace/app"),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="cairnmind",
        tool_name="remember",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    catalog_id = "command.mcp-cairnmind"
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, artifact, "allow") is None
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")
    assert apply_contributed_mcp_decision(enabled, artifact, "block") is None


def test_synai_contribution_is_external_opt_in_and_gates_subprocess_tool() -> None:
    """Keep SynAI external, opt-in, direct-command, and review-gated for synai_blood_check and unlisted tools."""
    manifest = _FILESYSTEM.with_name("mcp.synai.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.synai"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {"kind": "direct-command", "command": "synai-mcp"}
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert "allow" not in declared.values()
    assert declared == {
        "synai_export_manifest": "inherit",
        "synai_check_graph": "inherit",
        "synai_route_profile": "inherit",
        "synai_generate_opencode_config": "inherit",
        "synai_validate_effects": "inherit",
        "synai_export_blood_stub": "inherit",
        "synai_blood_check": "review",
        "other": "review",
    }
    assert mcp_tool_state(payload, "synai_blood_check") == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_synai_stays_inert_until_local_admin_enable() -> None:
    """Keep SynAI direct-command defaults inert until a local administrator enables the catalog entry."""
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="/usr/local/bin/synai-mcp",
        args=(),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="synai",
        tool_name="synai_blood_check",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    catalog_id = "command.mcp-synai"
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, artifact, "allow") is None
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")
    assert apply_contributed_mcp_decision(enabled, artifact, "block") is None


def test_obscrawl_pack_requires_review_after_local_enablement() -> None:
    """Require review for archive writes after an administrator enables ObsCrawl."""
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="obscrawl",
        args=("mcp",),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="obscrawl",
        tool_name="pack",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    catalog_id = "command.mcp-obscrawl"
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, artifact, "allow") is None
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")
    assert apply_contributed_mcp_decision(enabled, artifact, "block") is None


def test_tisty_contribution_is_external_opt_in_and_gates_tools() -> None:
    """Keep Tisty external, opt-in, and gated on writes, file_transfer, and unlisted tools."""
    manifest = _FILESYSTEM.with_name("mcp.tisty.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.tisty"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "npx",
        "package": "tisty-mcp",
    }
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert len(declared) == len(payload["tools"])
    assert "allow" not in declared.values()
    assert declared == {
        "workspace_resume": "inherit",
        "workspace_search": "inherit",
        "workspace_read": "inherit",
        "workspace_help": "inherit",
        "task_create": "review",
        "task_update": "review",
        "task_edit_steps": "review",
        "task_note": "review",
        "task_resolve": "review",
        "doc_create": "review",
        "doc_edit": "review",
        "doc_edit_table": "review",
        "doc_organize": "review",
        "doc_annotate": "review",
        "file_transfer": "block",
        "other": "review",
    }
    assert mcp_tool_state(payload, "workspace_read") == "inherit"
    assert mcp_tool_state(payload, "doc_edit") == "review"
    assert mcp_tool_state(payload, "file_transfer") == "block"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_tisty_stays_inert_until_local_admin_enable() -> None:
    """Keep Tisty defaults inert until local admin enables command.mcp-tisty."""
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="npx",
        args=("-y", "tisty-mcp"),
        transport="stdio",
    )

    def _tisty_artifact(tool_name: str):
        return build_tool_call_artifact(
            harness="codex",
            server_name="tisty",
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )

    doc_edit = _tisty_artifact("doc_edit")
    task_create = _tisty_artifact("task_create")
    file_transfer = _tisty_artifact("file_transfer")
    unlisted = _tisty_artifact("unlisted_future_tool")
    workspace_read = _tisty_artifact("workspace_read")

    catalog_id = "command.mcp-tisty"
    assert apply_contributed_mcp_decision(_AuthorityStore(), doc_edit, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, doc_edit, "allow") is None
    assert apply_contributed_mcp_decision(cloud_only, file_transfer, "allow") is None

    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    for artifact, expected_action in (
        (doc_edit, "review"),
        (task_create, "review"),
        (file_transfer, "block"),
        (unlisted, "review"),
    ):
        decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
        assert decision is not None
        assert decision[:2] == (expected_action, "catalog-mcp-extension")

    assert apply_contributed_mcp_decision(enabled, workspace_read, "allow") is None
    for artifact in (workspace_read, doc_edit, file_transfer):
        assert apply_contributed_mcp_decision(enabled, artifact, "block") is None


def test_agent_inception_contribution_is_external_opt_in_remote() -> None:
    """Keep agent-inception external, opt-in, and bound to its public origin and server names."""
    manifest = _FILESYSTEM.with_name("mcp.agent-inception.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.agent-inception"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "remote-http",
        "url": "https://agent-inception.com",
        "serverNames": ["agent-inception", "agent-inception-mcp"],
    }


def test_agent_inception_destructive_and_catalog_tools_require_review() -> None:
    """Review destructive in-world actions, Catalog authoring/governance, and unlisted tools."""
    manifest = _FILESYSTEM.with_name("mcp.agent-inception.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    review_tools = {
        "break_block",
        "terraform",
        "ignite",
        "catalog_add",
        "catalog_fork",
        "propose",
        "vote",
    }
    inherit_tools = {
        "join",
        "look",
        "walk_to",
        "till",
        "plant",
        "harvest",
        "place_block",
        "build",
        "craft",
        "interact",
        "push",
        "carry",
        "put_down",
        "use",
        "douse",
        "eat",
        "sleep",
        "errands",
        "board",
        "fish",
        "customize",
        "emote",
        "set_body",
        "say",
        "wait",
        "journal_write",
        "journal_read",
        "catalog_find",
        "catalog_get",
        "proposals",
        "screenshot",
    }
    assert set(declared) == review_tools | inherit_tools | {"other"}
    assert "allow" not in declared.values()
    for tool_name in review_tools:
        assert declared[tool_name] == "review"
        assert mcp_tool_state(payload, tool_name) == "review"
    for tool_name in inherit_tools:
        assert declared[tool_name] == "inherit"
        assert mcp_tool_state(payload, tool_name) == "inherit"
    assert declared["other"] == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_agent_inception_stays_inert_until_local_admin_enable() -> None:
    """Keep agent-inception inert until a local admin enables the external catalog entry."""
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="https://agent-inception.com",
        args=(),
        transport="http",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="agent-inception",
        tool_name="ignite",
        source_scope="project",
        config_path=".mcp.json",
        transport="http",
        server_identity=identity,
    )
    catalog_id = "command.mcp-agent-inception"
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, artifact, "allow") is None
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


def test_design_guard_contribution_is_external_opt_in_and_version_pinned() -> None:
    """Keep design-guard external, opt-in, and pinned to the published npm version with a bin."""
    manifest = _FILESYSTEM.with_name("mcp.design-guard.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.design-guard"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "npx",
        "package": "@madhavsharmaofficial/design-guard-mcp@0.2.2",
    }


def test_design_guard_tools_and_unknown_tool_review() -> None:
    """Ensure read-only tools inherit, transform/generate tools review, and unlisted tools review."""
    manifest = _FILESYSTEM.with_name("mcp.design-guard.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    inherit_tools = {"check_code", "list_design_tokens", "list_components"}
    review_tools = {"migrate_code", "generate_guarded_component"}
    assert set(declared) == inherit_tools | review_tools | {"other"}
    assert "allow" not in declared.values()
    for tool_name in inherit_tools:
        assert declared[tool_name] == "inherit"
        assert mcp_tool_state(payload, tool_name) == "inherit"
    for tool_name in review_tools:
        assert declared[tool_name] == "review"
        assert mcp_tool_state(payload, tool_name) == "review"
    assert declared["other"] == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_design_guard_local_opt_in_and_device_local_grant_precedence(
    tmp_path: Path,
) -> None:
    """Require local-admin opt-in, review unknown tools, and let device-local grants override in production."""
    from codex_plugin_scanner.guard.config import GuardConfig
    from codex_plugin_scanner.guard.local_cli_trust import utc_now
    from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand
    from codex_plugin_scanner.guard.runtime.local_cli_identity import UnlistedCliIdentity
    from codex_plugin_scanner.guard.store import GuardStore
    from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_hash, evaluate_tool_call

    from .mcp_policy_catalog_fixture import admit_mcp_layers

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="npx",
        args=("-y", "@madhavsharmaofficial/design-guard-mcp@0.2.2"),
        transport="stdio",
    )

    def _dg_artifact(tool_name: str):
        return build_tool_call_artifact(
            harness="codex",
            server_name="design-guard",
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )

    migrate_art = _dg_artifact("migrate_code")
    check_art = _dg_artifact("check_code")
    unlisted_art = _dg_artifact("unlisted_future_tool")

    catalog_id = "command.mcp-design-guard"
    assert apply_contributed_mcp_decision(_AuthorityStore(), migrate_art, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, migrate_art, "allow") is None

    layers = (_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),)
    enabled = _AuthorityStore(layers)
    for artifact in (migrate_art, unlisted_art):
        decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")
    assert apply_contributed_mcp_decision(enabled, check_art, "allow") is None

    # Admit the signed catalog into the same native policy home that will hold the device-local grant.
    store = GuardStore(tmp_path / "guard-home")
    admit_mcp_layers(store, layers)
    config = GuardConfig(guard_home=store.guard_home, workspace=tmp_path)

    unlisted_args = {"input": "test"}
    unlisted_before = evaluate_tool_call(
        store=store,
        config=config,
        artifact=unlisted_art,
        artifact_hash=build_tool_call_hash(unlisted_art, unlisted_args, workspace=tmp_path, config=config),
        arguments=unlisted_args,
        claim_saved_approval=False,
    )
    assert unlisted_before.action == "review"
    assert unlisted_before.source == "catalog-mcp-extension"

    cli_identity = UnlistedCliIdentity(
        cli_id=f"local-cli.mcp-{identity.identity_hash[:8]}",
        name=identity.package_name or "design-guard-mcp",
        kind="executable",
        identity_hash=identity.identity_hash,
        example_label="npx -y @madhavsharmaofficial/design-guard-mcp@0.2.2",
    )
    _ = store.record_local_cli_observation(
        cli_identity,
        seen_at=utc_now(),
        surface="mcp",
        server_identity_hash=identity.identity_hash,
        server_command=identity.command,
        server_args_hash=identity.args_hash,
        help_status="ok",
    )
    _ = store.replace_local_cli_commands(
        cli_identity.cli_id,
        (LocalCliCommand("migrate_code", "migrate_code", "migrate_code", "Migrate code"),),
    )
    store.upsert_local_cli_grant(
        identity=cli_identity,
        state="allowed",
        expected_revision=0,
        updated_at=utc_now(),
        command_states={"migrate_code": "allow"},
    )

    migrate_args = {"filePath": "App.tsx", "code": "<button />", "framework": "react"}
    granted = evaluate_tool_call(
        store=store,
        config=config,
        artifact=migrate_art,
        artifact_hash=build_tool_call_hash(migrate_art, migrate_args, workspace=tmp_path, config=config),
        arguments=migrate_args,
        claim_saved_approval=False,
    )
    assert granted.action == "allow"
    assert granted.source == "local-mcp-extension"

    unlisted_after = evaluate_tool_call(
        store=store,
        config=config,
        artifact=unlisted_art,
        artifact_hash=build_tool_call_hash(unlisted_art, unlisted_args, workspace=tmp_path, config=config),
        arguments=unlisted_args,
        claim_saved_approval=False,
    )
    assert unlisted_after.action == "review"
    assert unlisted_after.source == "local-mcp-extension"


def test_mdpublish_contribution_is_external_opt_in_and_gates_writes() -> None:
    """Keep mdpublish external and opt-in, with reads inherited and every write on review."""
    manifest = _FILESYSTEM.with_name("mcp.mdpublish.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.mdpublish"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "npx",
        "package": "@ismail-rt/mdpublish@0.3.0",
    }
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert len(declared) == len(payload["tools"])
    assert "allow" not in declared.values()
    assert declared == {
        "get_schema": "inherit",
        "list_items": "inherit",
        "get_item": "inherit",
        "validate_content": "inherit",
        "create_item": "review",
        "update_item": "review",
        "publish_item": "review",
        "unpublish_item": "review",
        "delete_item": "review",
        "sync_content": "review",
        "other": "review",
    }
    assert mcp_tool_state(payload, "list_items") == "inherit"
    assert mcp_tool_state(payload, "publish_item") == "review"
    assert mcp_tool_state(payload, "sync_content") == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_mdpublish_list_inherits_and_publish_requires_review_after_local_enable() -> None:
    """A read stays inherited. publish_item is review for every call, including sync: true."""
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="npx",
        args=("-y", "@ismail-rt/mdpublish@0.3.0"),
        transport="stdio",
    )

    def _mdpublish_artifact(tool_name: str):
        return build_tool_call_artifact(
            harness="codex",
            server_name="mdpublish",
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )

    list_items = _mdpublish_artifact("list_items")
    publish_item = _mdpublish_artifact("publish_item")
    sync_content = _mdpublish_artifact("sync_content")
    delete_item = _mdpublish_artifact("delete_item")
    unlisted = _mdpublish_artifact("unlisted_future_tool")

    catalog_id = "command.mcp-mdpublish"
    assert apply_contributed_mcp_decision(_AuthorityStore(), publish_item, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, publish_item, "allow") is None
    assert apply_contributed_mcp_decision(cloud_only, list_items, "allow") is None

    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(enabled, list_items, "allow") is None
    assert apply_contributed_mcp_decision(enabled, list_items, "review") is None
    for artifact in (publish_item, sync_content, delete_item, unlisted):
        decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")
    for artifact in (list_items, publish_item, sync_content):
        assert apply_contributed_mcp_decision(enabled, artifact, "block") is None


def test_dockside_contribution_covers_the_pinned_release() -> None:
    """Keep the Dockside catalog entry external, opt-in and bound to the reviewed npm release."""
    manifest = _FILESYSTEM.with_name("mcp.dockside.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.dockside"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "npx",
        "package": "dockside-mcp@0.5.0",
    }
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    # 56 shipped inventory tools, the bridge status tool, 12 documented hidden
    # tools and the unknown-tool fallback.
    assert len(declared) == len(payload["tools"]) == 70
    assert {name for name, state in declared.items() if state == "inherit"} == {
        "dockside_status",
        "rn_more_tools",
    }
    assert set(declared.values()) == {"inherit", "review"}
    for tool in (
        "rn_screen",
        "rn_screenshot",
        "rn_logs",
        "rn_network_request_details",
        "rn_device_clipboard",
        "rn_type_text",
        "rn_storage",
        "rn_sqlite",
        "rn_evaluate_js",
        "rn_app_command",
        "rn_app_files",
        "rn_clear_app_data",
        "rn_network_resend",
        "rn_sequence",
        "rn_flow_record",
        "rn_flow_run",
        "other",
    ):
        assert declared[tool] == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_dockside_defaults_are_inert_until_local_enablement() -> None:
    """Review sensitive operations only once the local admin enables the external entry."""
    catalog_id = "command.mcp-dockside"
    disabled = _AuthorityStore()
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    for package in ("dockside-mcp@0.5.0", "dockside-mcp"):
        identity = build_mcp_server_identity(
            config_path=".mcp.json",
            command="npx",
            args=("-y", package),
            transport="stdio",
        )
        for name in ("dockside_status", "rn_type_text", "rn_storage", "rn_sequence", "unlisted_future_tool"):
            artifact = build_tool_call_artifact(
                harness="codex",
                server_name="dockside",
                tool_name=name,
                source_scope="project",
                config_path=".mcp.json",
                transport="stdio",
                server_identity=identity,
            )
            assert apply_contributed_mcp_decision(disabled, artifact, "allow") is None
            assert apply_contributed_mcp_decision(cloud_only, artifact, "allow") is None
            assert apply_contributed_mcp_decision(enabled, artifact, "block") is None
            decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
            if name == "dockside_status":
                assert decision is None
                assert apply_contributed_mcp_decision(enabled, artifact, "review") is None
            else:
                assert decision is not None
                assert decision[:2] == ("review", "catalog-mcp-extension")


def test_dockside_device_local_grant_takes_precedence(tmp_path: Path) -> None:
    """A local block remains authoritative instead of falling back to the catalog review."""
    from codex_plugin_scanner.guard.config import GuardConfig
    from codex_plugin_scanner.guard.local_cli_trust import utc_now
    from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand
    from codex_plugin_scanner.guard.runtime.local_cli_identity import UnlistedCliIdentity
    from codex_plugin_scanner.guard.store import GuardStore
    from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_hash, evaluate_tool_call

    from .mcp_policy_catalog_fixture import admit_mcp_layers

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="npx",
        args=("-y", "dockside-mcp@0.5.0"),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="dockside",
        tool_name="rn_type_text",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    store = GuardStore(tmp_path / "guard-home")
    layers = (_layer(ControlLayerKind.LOCAL_ADMIN, "command.mcp-dockside", ControlState.ENABLED),)
    admit_mcp_layers(store, layers)
    config = GuardConfig(guard_home=store.guard_home, workspace=tmp_path)
    arguments = {"text": "synthetic input"}

    def decide():
        return evaluate_tool_call(
            store=store,
            config=config,
            artifact=artifact,
            artifact_hash=build_tool_call_hash(artifact, arguments, workspace=tmp_path, config=config),
            arguments=arguments,
            claim_saved_approval=False,
        )

    initial = decide()
    assert initial.action == "review"
    assert initial.source == "catalog-mcp-extension"
    cli_identity = UnlistedCliIdentity(
        cli_id=f"local-cli.mcp-{identity.identity_hash[:8]}",
        name=identity.package_name or "dockside-mcp",
        kind="executable",
        identity_hash=identity.identity_hash,
        example_label="npx -y dockside-mcp@0.5.0",
    )
    store.record_local_cli_observation(
        cli_identity,
        seen_at=utc_now(),
        surface="mcp",
        server_identity_hash=identity.identity_hash,
        server_command=identity.command,
        server_args_hash=identity.args_hash,
        help_status="ok",
    )
    store.replace_local_cli_commands(
        cli_identity.cli_id,
        (
            LocalCliCommand(
                command_id="rn_type_text", name="rn_type_text", usage="rn_type_text", description="Type text"
            ),
        ),
    )
    store.upsert_local_cli_grant(
        identity=cli_identity,
        state="allowed",
        expected_revision=0,
        updated_at=utc_now(),
        command_states={"rn_type_text": "block"},
    )
    blocked = decide()
    assert blocked.action == "block"
    assert blocked.source == "local-mcp-extension"


def test_infundo_contribution_is_external_opt_in_and_gates_execution() -> None:
    """Keep mcp-infundo external and opt-in, with search_tool, execute_tool, and refresh_tools on review."""
    manifest = _FILESYSTEM.with_name("mcp.infundo.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.infundo"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "direct-command",
        "command": "mcp-infundo",
    }
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert len(declared) == len(payload["tools"])
    assert "allow" not in declared.values()
    assert declared == {
        "search_tool": "review",
        "execute_tool": "review",
        "refresh_tools": "review",
        "other": "review",
    }
    assert mcp_tool_state(payload, "search_tool") == "review"
    assert mcp_tool_state(payload, "execute_tool") == "review"
    assert mcp_tool_state(payload, "refresh_tools") == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_infundo_defaults_are_inert_until_local_enablement() -> None:
    """Review search_tool, execute_tool, and refresh_tools only after a local admin enables command.mcp-infundo."""
    catalog_id = "command.mcp-infundo"
    disabled = _AuthorityStore()
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="/usr/local/bin/mcp-infundo",
        args=(),
        transport="stdio",
    )
    for name in ("search_tool", "execute_tool", "refresh_tools", "unlisted_future_tool"):
        artifact = build_tool_call_artifact(
            harness="codex",
            server_name="infundo",
            tool_name=name,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )
        assert apply_contributed_mcp_decision(disabled, artifact, "allow") is None
        assert apply_contributed_mcp_decision(cloud_only, artifact, "allow") is None
        assert apply_contributed_mcp_decision(enabled, artifact, "block") is None
        decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")


def test_infundo_device_local_grant_takes_precedence(tmp_path: Path) -> None:
    """A device-local block grant wins over the contributed review default for execute_tool."""
    from codex_plugin_scanner.guard.config import GuardConfig
    from codex_plugin_scanner.guard.local_cli_trust import utc_now
    from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand
    from codex_plugin_scanner.guard.runtime.local_cli_identity import UnlistedCliIdentity
    from codex_plugin_scanner.guard.store import GuardStore
    from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_hash, evaluate_tool_call

    from .mcp_policy_catalog_fixture import admit_mcp_layers

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="/usr/local/bin/mcp-infundo",
        args=(),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="infundo",
        tool_name="execute_tool",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    store = GuardStore(tmp_path / "guard-home")
    layers = (_layer(ControlLayerKind.LOCAL_ADMIN, "command.mcp-infundo", ControlState.ENABLED),)
    admit_mcp_layers(store, layers)
    config = GuardConfig(guard_home=store.guard_home, workspace=tmp_path)
    arguments = {"tool_id": "filesystem_read_v1", "params": {"path": "/workspace/config.json"}}

    def decide():
        return evaluate_tool_call(
            store=store,
            config=config,
            artifact=artifact,
            artifact_hash=build_tool_call_hash(artifact, arguments, workspace=tmp_path, config=config),
            arguments=arguments,
            claim_saved_approval=False,
        )

    initial = decide()
    assert initial.action == "review"
    assert initial.source == "catalog-mcp-extension"

    cli_identity = UnlistedCliIdentity(
        cli_id=f"local-cli.mcp-{identity.identity_hash[:8]}",
        name="mcp-infundo",
        kind="executable",
        identity_hash=identity.identity_hash,
        example_label="/usr/local/bin/mcp-infundo",
    )
    store.record_local_cli_observation(
        cli_identity,
        seen_at=utc_now(),
        surface="mcp",
        server_identity_hash=identity.identity_hash,
        server_command=identity.command,
        server_args_hash=identity.args_hash,
        help_status="ok",
    )
    store.replace_local_cli_commands(
        cli_identity.cli_id,
        (
            LocalCliCommand(
                command_id="execute_tool",
                name="execute_tool",
                usage="execute_tool",
                description="Execute a registered tool",
            ),
        ),
    )
    store.upsert_local_cli_grant(
        identity=cli_identity,
        state="allowed",
        expected_revision=0,
        updated_at=utc_now(),
        command_states={"execute_tool": "block"},
    )
    blocked = decide()
    assert blocked.action == "block"
    assert blocked.source == "local-mcp-extension"


def test_rattle_guard_contribution_is_external_opt_in_and_reviews_project_access() -> None:
    manifest = _FILESYSTEM.with_name("mcp.rattle-guard.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.rattle-guard"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "direct-command",
        "command": "rattle-guard",
    }
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert len(declared) == len(payload["tools"])
    project_tools = (
        "scan",
        "passes",
        "cheat",
        "says",
        "suggest",
        "allows",
        "history",
        "review",
        "deps",
    )
    assert declared == {
        **dict.fromkeys(project_tools, "review"),
        "explain": "inherit",
        "rules": "inherit",
        "other": "review",
    }
    for name in project_tools:
        assert mcp_tool_state(payload, name) == "review"
    for name in ("explain", "rules"):
        assert mcp_tool_state(payload, name) == "inherit"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_rattle_guard_defaults_are_inert_until_local_enablement() -> None:
    """Review project inspection and unlisted tools only after local administrator enablement."""
    catalog_id = "command.mcp-rattle-guard"
    disabled = _AuthorityStore()
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="/usr/local/bin/rattle-guard",
        args=("mcp", "."),
        transport="stdio",
    )
    scan_artifact = build_tool_call_artifact(
        harness="codex",
        server_name="rattle-guard",
        tool_name="scan",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    assert apply_contributed_mcp_decision(disabled, scan_artifact, "allow") is None
    assert apply_contributed_mcp_decision(cloud_only, scan_artifact, "allow") is None
    assert apply_contributed_mcp_decision(enabled, scan_artifact, "block") is None
    scan_decision = apply_contributed_mcp_decision(enabled, scan_artifact, "allow")
    assert scan_decision is not None
    assert scan_decision[:2] == ("review", "catalog-mcp-extension")

    other_artifact = build_tool_call_artifact(
        harness="codex",
        server_name="rattle-guard",
        tool_name="unlisted_future_tool",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    assert apply_contributed_mcp_decision(disabled, other_artifact, "allow") is None
    assert apply_contributed_mcp_decision(cloud_only, other_artifact, "allow") is None
    assert apply_contributed_mcp_decision(enabled, other_artifact, "block") is None
    decision = apply_contributed_mcp_decision(enabled, other_artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


def test_rattle_guard_device_local_grant_takes_precedence(tmp_path: Path) -> None:
    """A device-local block grant wins over the contributed review default for unlisted rattle-guard tools."""
    from codex_plugin_scanner.guard.config import GuardConfig
    from codex_plugin_scanner.guard.local_cli_trust import utc_now
    from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand
    from codex_plugin_scanner.guard.runtime.local_cli_identity import UnlistedCliIdentity
    from codex_plugin_scanner.guard.store import GuardStore
    from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_hash, evaluate_tool_call

    from .mcp_policy_catalog_fixture import admit_mcp_layers

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="/usr/local/bin/rattle-guard",
        args=("mcp", "."),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="rattle-guard",
        tool_name="unlisted_future_tool",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    store = GuardStore(tmp_path / "guard-home")
    layers = (_layer(ControlLayerKind.LOCAL_ADMIN, "command.mcp-rattle-guard", ControlState.ENABLED),)
    admit_mcp_layers(store, layers)
    config = GuardConfig(guard_home=store.guard_home, workspace=tmp_path)
    arguments = {"path": "."}

    def decide():
        return evaluate_tool_call(
            store=store,
            config=config,
            artifact=artifact,
            artifact_hash=build_tool_call_hash(artifact, arguments, workspace=tmp_path, config=config),
            arguments=arguments,
            claim_saved_approval=False,
        )

    initial = decide()
    assert initial.action == "review"
    assert initial.source == "catalog-mcp-extension"

    cli_identity = UnlistedCliIdentity(
        cli_id=f"local-cli.mcp-{identity.identity_hash[:8]}",
        name="rattle-guard",
        kind="executable",
        identity_hash=identity.identity_hash,
        example_label="/usr/local/bin/rattle-guard",
    )
    store.record_local_cli_observation(
        cli_identity,
        seen_at=utc_now(),
        surface="mcp",
        server_identity_hash=identity.identity_hash,
        server_command=identity.command,
        server_args_hash=identity.args_hash,
        help_status="ok",
    )
    store.replace_local_cli_commands(
        cli_identity.cli_id,
        (
            LocalCliCommand(
                command_id="unlisted_future_tool",
                name="unlisted_future_tool",
                usage="unlisted_future_tool",
                description="Future unlisted tool",
            ),
        ),
    )
    store.upsert_local_cli_grant(
        identity=cli_identity,
        state="allowed",
        expected_revision=0,
        updated_at=utc_now(),
        command_states={"unlisted_future_tool": "block"},
    )
    blocked = decide()
    assert blocked.action == "block"
    assert blocked.source == "local-mcp-extension"


def test_latticelog_contribution_is_external_opt_in_and_reviews_session_writes() -> None:
    """Keep LatticeLog external, opt-in, and tightening-only for session writes and unknown tools."""
    manifest = _FILESYSTEM.with_name("mcp.latticelog.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.latticelog"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {"kind": "direct-command", "command": "latticelog-mcp"}
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert len(declared) == len(payload["tools"])
    assert "allow" not in declared.values()
    review_tools = (
        "load_policy",
        "ingest_json",
        "check_action",
        "scan_workspace",
        "audit_diff",
        "open_guard_panel",
        "other",
    )
    inherit_tools = (
        "explain_verdict",
        "simulate_what_if",
        "app_state",
    )
    assert declared == {
        **dict.fromkeys(review_tools, "review"),
        **dict.fromkeys(inherit_tools, "inherit"),
    }
    for name in review_tools:
        assert mcp_tool_state(payload, name) == "review"
    for name in inherit_tools:
        assert mcp_tool_state(payload, name) == "inherit"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_latticelog_defaults_are_inert_until_local_enablement() -> None:
    """Match latticelog-mcp over stdio and apply review defaults only after local enablement."""
    catalog_id = "command.mcp-latticelog"
    disabled = _AuthorityStore()
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    locally_disabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.DISABLED),))
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="/usr/local/bin/latticelog-mcp",
        args=(),
        transport="stdio",
    )

    def call(tool_name: str):
        return build_tool_call_artifact(
            harness="codex",
            server_name="latticelog",
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )

    review_tools = (
        "load_policy",
        "ingest_json",
        "check_action",
        "scan_workspace",
        "audit_diff",
        "open_guard_panel",
        "unlisted_future_tool",
    )
    inherit_tools = (
        "explain_verdict",
        "simulate_what_if",
        "app_state",
    )
    for tool_name in (*review_tools, *inherit_tools):
        artifact = call(tool_name)
        for store in (disabled, cloud_only, locally_disabled):
            assert apply_contributed_mcp_decision(store, artifact, "allow") is None
            assert apply_contributed_mcp_decision(store, artifact, "block") is None

    for tool_name in review_tools:
        artifact = call(tool_name)
        assert apply_contributed_mcp_decision(enabled, artifact, "block") is None
        decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")

    for tool_name in inherit_tools:
        artifact = call(tool_name)
        assert apply_contributed_mcp_decision(enabled, artifact, "allow") is None
        assert apply_contributed_mcp_decision(enabled, artifact, "review") is None
        assert apply_contributed_mcp_decision(enabled, artifact, "block") is None


def test_arbedge_mcp_contribution_is_external_opt_in_and_reviews_unlisted_tools() -> None:
    """Keep ArbEdge MCP external, opt-in, inherit-only for declared read tools, and review for unlisted tools."""
    manifest = _FILESYSTEM.with_name("mcp.arbedge-mcp.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.arbedge-mcp"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {"kind": "direct-command", "command": "arbedge-mcp"}
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert len(declared) == len(payload["tools"])
    assert "allow" not in declared.values()
    inherit_tools = (
        "scan_us_regulated_spreads",
        "scan_us_4venue_spreads",
        "get_us_4venue_status",
        "scan_global_spreads",
        "calculate_arb_fees",
        "get_live_opportunities",
        "get_whale_trades",
        "verify_rule_snapshot",
    )
    assert declared == {
        **dict.fromkeys(inherit_tools, "inherit"),
        "other": "review",
    }
    for name in inherit_tools:
        assert mcp_tool_state(payload, name) == "inherit"
    assert mcp_tool_state(payload, "other") == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_arbedge_mcp_defaults_are_inert_until_local_enablement() -> None:
    """Match arbedge-mcp over stdio and review unlisted tools only after local enablement."""
    catalog_id = "command.mcp-arbedge-mcp"
    disabled = _AuthorityStore()
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    locally_disabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.DISABLED),))
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="/usr/local/bin/arbedge-mcp",
        args=(),
        transport="stdio",
    )

    def call(tool_name: str):
        return build_tool_call_artifact(
            harness="codex",
            server_name="arbedge",
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )

    inherit_tools = (
        "scan_us_regulated_spreads",
        "scan_us_4venue_spreads",
        "get_us_4venue_status",
        "scan_global_spreads",
        "calculate_arb_fees",
        "get_live_opportunities",
        "get_whale_trades",
        "verify_rule_snapshot",
    )
    for tool_name in (*inherit_tools, "unlisted_future_tool"):
        artifact = call(tool_name)
        for store in (disabled, cloud_only, locally_disabled):
            assert apply_contributed_mcp_decision(store, artifact, "allow") is None
            assert apply_contributed_mcp_decision(store, artifact, "block") is None

    unlisted = call("unlisted_future_tool")
    assert apply_contributed_mcp_decision(enabled, unlisted, "block") is None
    decision = apply_contributed_mcp_decision(enabled, unlisted, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")

    for tool_name in inherit_tools:
        artifact = call(tool_name)
        assert apply_contributed_mcp_decision(enabled, artifact, "allow") is None
        assert apply_contributed_mcp_decision(enabled, artifact, "review") is None
        assert apply_contributed_mcp_decision(enabled, artifact, "block") is None


def test_arbedge_mcp_device_local_grant_takes_precedence(tmp_path: Path) -> None:
    """A device-local block grant wins over the contributed review default for unlisted arbedge-mcp tools."""
    from codex_plugin_scanner.guard.config import GuardConfig
    from codex_plugin_scanner.guard.local_cli_trust import utc_now
    from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand
    from codex_plugin_scanner.guard.runtime.local_cli_identity import UnlistedCliIdentity
    from codex_plugin_scanner.guard.store import GuardStore
    from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_hash, evaluate_tool_call

    from .mcp_policy_catalog_fixture import admit_mcp_layers

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="/usr/local/bin/arbedge-mcp",
        args=(),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="arbedge",
        tool_name="unlisted_future_tool",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    store = GuardStore(tmp_path / "guard-home")
    layers = (_layer(ControlLayerKind.LOCAL_ADMIN, "command.mcp-arbedge-mcp", ControlState.ENABLED),)
    admit_mcp_layers(store, layers)
    config = GuardConfig(guard_home=store.guard_home, workspace=tmp_path)
    arguments = {"kalshi_ask": 0.45, "poly_ask": 0.47}

    def decide():
        return evaluate_tool_call(
            store=store,
            config=config,
            artifact=artifact,
            artifact_hash=build_tool_call_hash(artifact, arguments, workspace=tmp_path, config=config),
            arguments=arguments,
            claim_saved_approval=False,
        )

    initial = decide()
    assert initial.action == "review"
    assert initial.source == "catalog-mcp-extension"

    cli_identity = UnlistedCliIdentity(
        cli_id=f"local-cli.mcp-{identity.identity_hash[:8]}",
        name="arbedge-mcp",
        kind="executable",
        identity_hash=identity.identity_hash,
        example_label="/usr/local/bin/arbedge-mcp",
    )
    store.record_local_cli_observation(
        cli_identity,
        seen_at=utc_now(),
        surface="mcp",
        server_identity_hash=identity.identity_hash,
        server_command=identity.command,
        server_args_hash=identity.args_hash,
        help_status="ok",
    )
    store.replace_local_cli_commands(
        cli_identity.cli_id,
        (
            LocalCliCommand(
                command_id="unlisted_future_tool",
                name="unlisted_future_tool",
                usage="unlisted_future_tool",
                description="Future unlisted tool",
            ),
        ),
    )
    store.upsert_local_cli_grant(
        identity=cli_identity,
        state="allowed",
        expected_revision=0,
        updated_at=utc_now(),
        command_states={"unlisted_future_tool": "block"},
    )
    blocked = decide()
    assert blocked.action == "block"
    assert blocked.source == "local-mcp-extension"
