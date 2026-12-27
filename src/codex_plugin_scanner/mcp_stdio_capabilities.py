"""Protocol-specific capability validation for MCP stdio discovery."""

import re
from datetime import datetime
from decimal import Decimal

MCP_PROTOCOL_VERSIONS = ("2026-07-28", "2025-11-25")
SESSION_VERSIONS = (MCP_PROTOCOL_VERSIONS[1], "2025-06-18", "2025-03-26")
SUPPORTED_VERSIONS = (MCP_PROTOCOL_VERSIONS[0], *SESSION_VERSIONS)
_DISCOVERY_FIELDS = ("tools", "resources", "prompts")


class _RoundedFraction(float):
    """Preserve a JSON number that would change on a float round trip."""

    def __new__(cls, exact: Decimal) -> "_RoundedFraction":
        return super().__new__(cls, float(exact))

    def __init__(self, exact: Decimal) -> None:
        self.exact: Decimal = exact


def _number(value: object) -> int | float | Decimal | None:
    if isinstance(value, _RoundedFraction):
        return value.exact
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _named_entry(value: object) -> bool:
    return (
        isinstance(value, dict)
        and isinstance(value.get("name"), str)
        and bool(value["name"].strip())
        and all(isinstance(value.get(key, ""), str) for key in ("title", "description"))
    )


def _resource_annotations(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    priority = _number(value.get("priority", 0))
    audience = value.get("audience", [])
    return (
        priority is not None
        and 0 <= priority <= 1
        and isinstance(audience, list)
        and all(role in ("user", "assistant") for role in audience)
        and isinstance(value.get("lastModified", ""), str)
    )


def valid_list_metadata(field: str, items: list[object]) -> bool:
    """Validate advertised prompt and resource metadata without reading their content."""
    for item in items:
        if not isinstance(item, dict) or not _named_entry(item) or not isinstance(item.get("_meta", {}), dict):
            return False
        if field == "resources":
            uri = item.get("uri")
            size = _number(item.get("size", 0))
            if not isinstance(uri, str) or not uri.strip() or not isinstance(item.get("mimeType", ""), str):
                return False
            if size is None or size < 0 or not _resource_annotations(item.get("annotations", {})):
                return False
        else:
            arguments = item.get("arguments", [])
            if not isinstance(arguments, list) or not all(
                isinstance(arg, dict) and _named_entry(arg) and isinstance(arg.get("required", False), bool)
                for arg in arguments
            ):
                return False
            if len({arg["name"] for arg in arguments}) != len(arguments):
                return False
    return True


def valid_list_cache(result: dict[str, object]) -> bool:
    ttl = _number(result.get("ttlMs"))
    return ttl is not None and 0 <= ttl < 2**53 and result.get("cacheScope") in ("public", "private")


def inconsistent_list(
    field: str, pages: list[dict[str, object]], messages: list[dict[str, object]], *, modern: bool
) -> bool:
    """Check identities within one server. No private name, URI or cursor leaves this function."""
    identity = {"resources": "uri", "skills": "uri", "tasks": "taskId"}.get(field, "name")
    seen: set[str] = set()
    for page in pages:
        if modern and page.get("cacheScope") != pages[0].get("cacheScope"):
            return True
        items = page[field]
        assert isinstance(items, list)
        for item in items:
            key = item[identity]
            if key in seen:
                return True
            seen.add(key)
    return any(message.get("method") == f"notifications/{field}/list_changed" for message in messages)


def advertises_task_listing(handshake: dict[str, object] | None) -> bool:
    capabilities = handshake.get("capabilities") if handshake else None
    tasks = capabilities.get("tasks") if isinstance(capabilities, dict) else None
    return isinstance(tasks, dict) and isinstance(tasks.get("list"), dict)


def _task_timestamp(value: object) -> bool:
    # fromisoformat normalizes invalid offset minutes and accepts offset seconds.
    if not isinstance(value, str) or not re.fullmatch(
        r"[^T]+T[0-9:.,]+(?:Z|[+-](?:[01][0-9]|2[0-3])(?::?[0-5][0-9])?)", value
    ):
        return False
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is not None
    except ValueError:
        return False


def _duration(value: object) -> bool:
    if isinstance(value, _RoundedFraction):
        return value.exact >= 0 and value.exact == value.exact.to_integral_value()
    return (type(value) is int or (type(value) is float and value.is_integer())) and value >= 0


def valid_task(value: object) -> bool:
    """Check task metadata in memory. Never request a task result."""
    if not isinstance(value, dict):
        return False
    task_id = value.get("taskId")
    ttl = value.get("ttl")
    interval = value.get("pollInterval", 0)
    return (
        isinstance(task_id, str)
        and bool(task_id.strip())
        and value.get("status") in ("working", "input_required", "completed", "failed", "cancelled")
        and isinstance(value.get("statusMessage", ""), str)
        and all(_task_timestamp(value.get(key)) for key in ("createdAt", "lastUpdatedAt"))
        and "ttl" in value
        and (ttl is None or _duration(ttl))
        and _duration(interval)
    )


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
        and result.get("protocolVersion") in SESSION_VERSIONS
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
