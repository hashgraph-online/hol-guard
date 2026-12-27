"""Redacted MCP discovery evidence. Only protocol constants and aggregates leave the probe."""

import json

from .mcp_stdio_capabilities import MCP_PROTOCOL_VERSIONS, SUPPORTED_VERSIONS


def _mcp_trace_summary(
    messages: list[dict[str, object]],
    skill_requests: set[int],
    protocol_version: str | None,
    first_tools_request: int,
    inventory: tuple[str, dict[str, int]] | None,
) -> str:
    allowed_result_keys = {
        "protocolVersion",
        "supportedVersions",
        "capabilities",
        "tools",
        "resources",
        "prompts",
        "tasks",
        "extensions",
    }
    allowed_capabilities = {"tools", "resources", "prompts", "logging", "completions", "tasks", "extensions"}
    summary: list[dict[str, object]] = []
    for message in messages:
        if "method" in message:
            continue
        entry: dict[str, object] = {}
        if isinstance(message.get("id"), int):
            entry["id"] = message["id"]
        if inventory is not None and entry.get("id") == first_tools_request:
            entry["toolInventory"] = {"sha256": inventory[0], "declaredEffects": inventory[1]}
        error = message.get("error")
        if isinstance(error, dict):
            error_code = error.get("code")
            if isinstance(error_code, int):
                entry["errorCode"] = error_code
        result = message.get("result")
        if isinstance(result, dict):
            entry["resultKeys"] = sorted(str(key) for key in result if str(key) in allowed_result_keys)
            if "resultType" in result:
                entry["resultComplete"] = result["resultType"] == "complete"
            if result.get("nextCursor") is not None:
                entry["hasNextPage"] = True
            for field in ("tools", "resources", "prompts", "tasks", "extensions"):
                value = result.get(field)
                if isinstance(value, list):
                    entry[f"{field}Count"] = len(value)
            skills = result.get("skills")
            if type(message.get("id")) is int and message["id"] in skill_requests and isinstance(skills, list):
                entry["skillsCount"] = len(skills)
            capabilities = result.get("capabilities")
            if isinstance(capabilities, dict):
                entry["capabilities"] = sorted(str(key) for key in capabilities if str(key) in allowed_capabilities)
                extensions = capabilities.get("extensions")
                if (
                    protocol_version == MCP_PROTOCOL_VERSIONS[0]
                    and entry.get("id") == 1
                    and isinstance(extensions, dict)
                    and isinstance(extensions.get("io.modelcontextprotocol/tasks"), dict)
                ):
                    entry["taskExtensionAdvertised"] = True
            protocol = result.get("protocolVersion")
            if isinstance(protocol, str) and protocol in SUPPORTED_VERSIONS:
                entry["protocolVersion"] = protocol
            supported_versions = result.get("supportedVersions")
            if isinstance(supported_versions, list):
                entry["supportedVersions"] = [
                    version for version in SUPPORTED_VERSIONS if version in supported_versions
                ]
        summary.append(entry)
    return json.dumps(summary, sort_keys=True, separators=(",", ":"))
