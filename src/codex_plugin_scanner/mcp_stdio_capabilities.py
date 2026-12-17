"""Protocol-specific capability validation for MCP stdio discovery."""

MCP_PROTOCOL_VERSIONS = ("2026-07-28", "2025-11-25")
_DISCOVERY_FIELDS = ("tools", "resources", "prompts")


def _named_entry(value: object) -> bool:
    return (
        isinstance(value, dict)
        and isinstance(value.get("name"), str)
        and bool(value["name"].strip())
        and all(isinstance(value.get(key, ""), str) for key in ("title", "description"))
    )


def valid_list_metadata(field: str, items: list[object]) -> bool:
    """Validate advertised prompt and resource metadata without reading their content."""
    for item in items:
        if not isinstance(item, dict) or not _named_entry(item) or not isinstance(item.get("_meta", {}), dict):
            return False
        if field == "resources":
            uri = item.get("uri")
            size = item.get("size", 0)
            if not isinstance(uri, str) or not uri.strip() or not isinstance(item.get("mimeType", ""), str):
                return False
            if type(size) not in (int, float) or size < 0 or not isinstance(item.get("annotations", {}), dict):
                return False
        else:
            arguments = item.get("arguments", [])
            if not isinstance(arguments, list) or not all(
                isinstance(arg, dict) and _named_entry(arg) and isinstance(arg.get("required", False), bool)
                for arg in arguments
            ):
                return False
    return True


def _valid_server_capabilities(capabilities: object, *, modern: bool) -> bool:
    """Check known declarations without closing the map to custom capabilities."""
    if not isinstance(capabilities, dict):
        return False
    for name in (*_DISCOVERY_FIELDS, "logging", "completions"):
        declaration = capabilities.get(name, {})
        if not isinstance(declaration, dict):
            return False
        if name in _DISCOVERY_FIELDS and not isinstance(declaration.get("listChanged", False), bool):
            return False
        if name == "resources" and not isinstance(declaration.get("subscribe", False), bool):
            return False
    maps = ("experimental", "extensions") if modern else ("experimental",)
    for name in maps:
        entries = capabilities.get(name, {})
        if not isinstance(entries, dict) or not all(isinstance(value, dict) for value in entries.values()):
            return False
    if modern:
        return True
    tasks = capabilities.get("tasks", {})
    if not isinstance(tasks, dict) or any(not isinstance(tasks.get(k, {}), dict) for k in ("list", "cancel")):
        return False
    for key in ("requests", "tools", "call"):
        tasks = tasks.get(key, {})
        if not isinstance(tasks, dict):
            return False
    return True


def _valid_legacy_mcp_initialization(result: object) -> bool:
    return (
        isinstance(result, dict)
        and result.get("protocolVersion") == MCP_PROTOCOL_VERSIONS[1]
        and _valid_server_capabilities(result.get("capabilities"), modern=False)
    )


def _valid_modern_mcp_discovery(result: object) -> bool:
    if not isinstance(result, dict):
        return False
    supported_versions = result.get("supportedVersions")
    return (
        result.get("resultType") == "complete"
        and _valid_server_capabilities(result.get("capabilities"), modern=True)
        and isinstance(supported_versions, list)
        and all(isinstance(version, str) for version in supported_versions)
        and MCP_PROTOCOL_VERSIONS[0] in supported_versions
    )
