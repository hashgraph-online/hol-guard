"""Bind tool aliases to each skill in the measured snapshot, before label aggregation."""

from __future__ import annotations

from .capabilities import _CATEGORY_KEYS
from .capability_snapshot import json_hash
from .skill_frontmatter import parse_skill_metadata


def _tools(fields: dict[str, object], depth: int, budget: list[int]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in fields.items():
        budget[0] -= 1 + len(key)
        if budget[0] < 0:
            raise ValueError
        if key in _CATEGORY_KEYS["tools"] or key.lower().endswith("tools"):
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
                if nested := _tools(child, depth + 1, budget):
                    owners[owner] = nested
            if owners:
                result[key] = owners
    return result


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
        if tools := _tools(fields, 0, [32768]):
            declarations[path] = tools
    return json_hash(declarations) if declarations else None
