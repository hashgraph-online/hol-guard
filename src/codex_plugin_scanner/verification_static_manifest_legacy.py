"""Prior-runtime implementation of offline manifest verification."""

from __future__ import annotations

import json
from pathlib import Path

from .marketplace_support import (
    extract_marketplace_source,
    load_marketplace_context,
    marketplace_label,
    validate_marketplace_path_requirements,
)
from .verification_case import VerificationCase
from .verification_static_manifest import INTERFACE_REQUIRED_FIELDS, _is_safe_relative_asset, _read_json


def _check_manifest(plugin_dir: Path) -> list[VerificationCase]:
    manifest_path = plugin_dir / ".codex-plugin" / "plugin.json"
    if not manifest_path.exists():
        return [
            VerificationCase(
                "manifest",
                "plugin.json exists",
                False,
                ".codex-plugin/plugin.json is missing",
                "missing-manifest",
            )
        ]

    payload = _read_json(plugin_dir, manifest_path)
    if payload is None:
        return [
            VerificationCase(
                "manifest",
                "plugin.json parses",
                False,
                "Invalid .codex-plugin/plugin.json",
                "invalid-json",
            )
        ]
    if not isinstance(payload, dict):
        return [
            VerificationCase(
                "manifest",
                "plugin.json shape",
                False,
                ".codex-plugin/plugin.json must be an object",
                "schema",
            )
        ]

    cases = [
        VerificationCase("manifest", "plugin.json parses", True, ".codex-plugin/plugin.json is valid JSON"),
    ]
    missing_required = [
        field
        for field in ("name", "version", "description")
        if not isinstance(payload.get(field), str) or not payload.get(field)
    ]
    cases.append(
        VerificationCase(
            "manifest",
            "required fields",
            not missing_required,
            "All required manifest fields are present"
            if not missing_required
            else f"Missing required manifest fields: {', '.join(missing_required)}",
            "schema" if missing_required else "pass",
        )
    )

    interface = payload.get("interface")
    if interface is None:
        cases.append(
            VerificationCase(
                "manifest",
                "interface metadata",
                True,
                "interface metadata not declared",
                "optional",
            )
        )
        return cases

    if not isinstance(interface, dict):
        cases.append(
            VerificationCase(
                "manifest",
                "interface metadata",
                False,
                "interface must be an object",
                "schema",
            )
        )
        return cases

    missing_interface = [
        field
        for field in INTERFACE_REQUIRED_FIELDS
        if not isinstance(interface.get(field), str) or not interface.get(field)
    ]
    cases.append(
        VerificationCase(
            "manifest",
            "interface metadata",
            not missing_interface,
            "interface metadata is publishable"
            if not missing_interface
            else f"Missing interface fields: {', '.join(missing_interface)}",
            "schema" if missing_interface else "pass",
        )
    )

    capabilities = interface.get("capabilities")
    capabilities_valid = (
        isinstance(capabilities, list)
        and bool(capabilities)
        and all(isinstance(item, str) and item for item in capabilities)
    )
    cases.append(
        VerificationCase(
            "manifest",
            "capability enumeration",
            capabilities_valid,
            "Capabilities are declared for discovery"
            if capabilities_valid
            else "interface.capabilities must be a non-empty string array",
            "schema" if not capabilities_valid else "pass",
        )
    )

    asset_refs: list[str] = []
    for field in ("composerIcon", "logo"):
        value = interface.get(field)
        if isinstance(value, str) and value:
            asset_refs.append(value)
    screenshots = interface.get("screenshots")
    if isinstance(screenshots, list):
        asset_refs.extend(value for value in screenshots if isinstance(value, str) and value)
    missing_assets = [value for value in asset_refs if not _is_safe_relative_asset(plugin_dir, value)]
    cases.append(
        VerificationCase(
            "manifest",
            "interface assets",
            not missing_assets,
            "Declared interface assets resolve inside the plugin"
            if not missing_assets
            else f"Missing or unsafe interface assets: {', '.join(missing_assets)}",
            "asset-missing" if missing_assets else "pass",
        )
    )
    return cases


def _check_marketplace(plugin_dir: Path) -> list[VerificationCase]:
    try:
        context = load_marketplace_context(plugin_dir)
    except json.JSONDecodeError:
        return [
            VerificationCase(
                "marketplace",
                "marketplace manifest parses",
                False,
                "Invalid marketplace manifest",
                "invalid-json",
            )
        ]
    except ValueError:
        return [
            VerificationCase(
                "marketplace",
                "marketplace manifest shape",
                False,
                "Marketplace manifest must be a JSON object",
                "schema",
            )
        ]

    if context is None:
        return [
            VerificationCase(
                "marketplace",
                "marketplace optional",
                True,
                "No marketplace manifest present",
                "optional",
            )
        ]

    file_label = marketplace_label(context)
    compatibility_message = " (legacy compatibility mode)" if context.legacy else ""
    cases = [
        VerificationCase(
            "marketplace",
            "marketplace manifest parses",
            True,
            f"{file_label} is valid JSON{compatibility_message}",
            "compatibility" if context.legacy else "pass",
        )
    ]
    has_name = isinstance(context.payload.get("name"), str) and bool(context.payload.get("name"))
    cases.append(
        VerificationCase(
            "marketplace",
            "marketplace name",
            has_name,
            "Marketplace name is declared" if has_name else f'{file_label} must declare a string "name"',
            "schema" if not has_name else ("compatibility" if context.legacy else "pass"),
        )
    )

    plugins = context.payload.get("plugins")
    if not isinstance(plugins, list) or not plugins:
        cases.append(
            VerificationCase(
                "marketplace",
                "plugins listed",
                False,
                "plugins array missing/empty",
                "schema",
            )
        )
        return cases

    cases.append(VerificationCase("marketplace", "plugins listed", True, "plugins found"))
    discovery_issues: list[str] = []
    policy_issues: list[str] = []
    for index, plugin in enumerate(plugins):
        if not isinstance(plugin, dict):
            discovery_issues.append(f"plugin[{index}] must be an object")
            continue
        if context.legacy:
            source_ref, _source_path = extract_marketplace_source(plugin)
            if not source_ref:
                discovery_issues.append(f"plugin[{index}] missing source")
        else:
            issue = validate_marketplace_path_requirements(context, plugin)
            if issue is not None:
                discovery_issues.append(f"plugin[{index}] {issue}")
        policy = plugin.get("policy")
        if not isinstance(policy, dict):
            policy_issues.append(f"plugin[{index}] missing policy object")
            continue
        if not isinstance(policy.get("installation"), str) or not policy.get("installation"):
            policy_issues.append(f"plugin[{index}] missing policy.installation")
        if not isinstance(policy.get("authentication"), str) or not policy.get("authentication"):
            policy_issues.append(f"plugin[{index}] missing policy.authentication")
        if not isinstance(plugin.get("category"), str) or not plugin.get("category"):
            policy_issues.append(f"plugin[{index}] missing category")

    cases.append(
        VerificationCase(
            "marketplace",
            "discovery simulation",
            not discovery_issues,
            "Marketplace entries are discoverable" if not discovery_issues else "; ".join(discovery_issues),
            "schema" if discovery_issues else ("compatibility" if context.legacy else "pass"),
        )
    )
    cases.append(
        VerificationCase(
            "marketplace",
            "policy metadata",
            not policy_issues,
            "Marketplace policy metadata is complete" if not policy_issues else "; ".join(policy_issues),
            "schema" if policy_issues else ("compatibility" if context.legacy else "pass"),
        )
    )
    return cases
