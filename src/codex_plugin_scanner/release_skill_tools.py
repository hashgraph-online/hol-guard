"""Bind tool aliases to each skill in the measured snapshot, before label aggregation."""

from __future__ import annotations

from .capabilities import (
    _CATEGORY_KEYS,
    _MAX_TRAVERSAL_NODES,
    _URL_KEY,
    CAPABILITY_MANIFEST_KEYS,
    _extract_manifest,
)
from .capability_snapshot import json_hash
from .skill_frontmatter import parse_skill_metadata


def _tool_key(key: str) -> bool:
    return key in _CATEGORY_KEYS["tools"] or key.lower().endswith("tools")


def _tools(fields: dict[str, object], depth: int, budget: list[int]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in fields.items():
        budget[0] -= 1 + len(key)
        if budget[0] < 0:
            raise ValueError
        if _tool_key(key):
            names = value if isinstance(value, list) else [value]
            for name in names:
                if not isinstance(name, str) or not name.strip():
                    raise ValueError
                budget[0] -= len(name)
                if budget[0] < 0:
                    raise ValueError
            result[key] = names
        elif key == "capabilities":
            if not isinstance(value, dict) or depth >= 4:
                raise ValueError
            # The scanner records every named capability, not only tools.
            # Unmeasured capabilities cannot support a no-change receipt.
            if not all(_tool_key(name) for name in value):
                raise ValueError
            if nested := _tools(value, depth + 1, budget):
                result[key] = nested
        elif key in {"mcpServers", "servers", "packages", "remotes"}:
            if depth >= 4 or not isinstance(value, (list, dict)):
                raise ValueError
            children = value.items() if isinstance(value, dict) else enumerate(value)
            owners = {}
            for owner, child in children:
                budget[0] -= 1 + len(str(owner))
                if budget[0] < 0 or not isinstance(child, dict):
                    raise ValueError
                # Package coordinates are not part of this per-skill tool hash.
                # Even incomplete or malformed coordinates can identify a different package.
                if key == "packages" and any(name in child for name in ("registryType", "identifier", "version")):
                    raise ValueError
                # These containers are also network destination declarations.
                # The scanner recognizes URL-shaped keys inside their mappings.
                if key in {"servers", "remotes"} and any(
                    _URL_KEY.search(name) and not _tool_key(name) for name in child
                ):
                    raise ValueError
                nested = _tools(child, depth + 1, budget)
                if nested:
                    owners[owner] = nested
                else:
                    # The scanner records named integrations even without tools.
                    # Their per-skill identity is not measured by this hash.
                    raise ValueError
            if owners:
                result[key] = owners
        elif key in CAPABILITY_MANIFEST_KEYS or key == "httpUrl":
            # Explicitly disabled or empty list fields contribute no scanner labels.
            # Do not treat arbitrary redacted values or named capabilities as inert.
            if key == "httpUrl" or not (value is False or (isinstance(value, list) and not value)):
                raise ValueError
    return result


def _measured_labels_only(fields: dict[str, object]) -> bool:
    """Use the scanner's own bounded label extraction, never a second classifier."""
    labels: set[str] = set()
    state = {"nodes": 0}
    _extract_manifest(fields, labels, state=state)
    if state["nodes"] >= _MAX_TRAVERSAL_NODES:
        return False
    # A capability category may itself contain colons. Only scanner-emitted
    # markers for already measured tool names can authorize a longer prefix.
    tool_categories = {
        name
        for label in labels
        if label.startswith("capability:") and _tool_key(name := label.removeprefix("capability:"))
    }
    for label in labels:
        category, _, name = label.partition(":")
        # _tools already required a measured tool owner for every integration.
        if _tool_key(category) or category == "integration" or (category == "capability" and name in tool_categories):
            continue
        # Do not let a tool alias masquerade as an unmeasured scanner category.
        if category in _CATEGORY_KEYS or category in {
            "capability",
            "prompt_name",
            "launch_package",
            "launch_target",
            "launch_registry",
        }:
            return False
        if any(label[:index] in tool_categories for index, char in enumerate(label) if char == ":"):
            continue
        return False
    return True


def skill_tools(snapshot: str) -> str | None:
    parts = iter(snapshot.removesuffix("\0").split("\0"))
    declarations = {}
    for path, body in zip(parts, parts, strict=True):
        binary = path.startswith((":b:", ":X:"))
        if binary or path.startswith(":x:"):
            path = path[3:]
        if path.rsplit("/", 1)[-1] != "SKILL.md":
            continue
        if binary:
            body = bytes.fromhex(body).decode("utf-8")
        fields = parse_skill_metadata(body, verify=True)
        if fields is None:
            raise ValueError
        if "allowed-tools" in fields and not isinstance(fields["allowed-tools"], str):
            raise ValueError
        tools = _tools(fields, 0, [32768])
        if not _measured_labels_only(fields):
            raise ValueError
        if tools:
            declarations[path] = tools
    return json_hash(declarations) if declarations else None
