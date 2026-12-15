"""Check discovered tool definitions against bundled JSON Schema dialects."""

from __future__ import annotations

from functools import lru_cache


def has_tool_schema(tool: object, *, modern: bool) -> bool:
    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"].strip():
        return False
    input_schema = tool.get("inputSchema")
    if not isinstance(input_schema, dict) or input_schema.get("type") != "object":
        return False
    if "outputSchema" not in tool:
        return True
    output_schema = tool["outputSchema"]
    return isinstance(output_schema, dict) and (modern or output_schema.get("type") == "object")


@lru_cache(maxsize=1)
def _meta_validators():
    from jsonschema import (
        Draft4Validator,
        Draft6Validator,
        Draft7Validator,
        Draft201909Validator,
        Draft202012Validator,
        FormatChecker,
    )
    from referencing.jsonschema import specification_with

    formats = FormatChecker(formats=("uri", "uri-reference"))
    bundled = (Draft4Validator, Draft6Validator, Draft7Validator, Draft201909Validator, Draft202012Validator)
    # Only evaluate the bundled meta-schema. Tool references, formats and
    # patterns are data, never instructions to fetch or execute anything.
    validators = {}
    for cls in bundled:
        identifier = cls.ID_OF(cls.META_SCHEMA)
        if not identifier:
            continue
        uri = identifier.removesuffix("#")
        validators[uri] = (cls(cls.META_SCHEMA, format_checker=formats), specification_with(uri))
    return validators


def _within_budget(schemas: list[object]) -> bool:
    # Bound work across all pages before meta-validation. Older drafts can
    # compare every pair of entries in an array of objects for uniqueness.
    remaining = 8192
    stack = [(schema, 0) for schema in schemas]
    while stack:
        item, depth = stack.pop()
        remaining -= 1
        if remaining < 0 or depth > 32:
            return False
        if isinstance(item, list):
            if len(item) > 256:
                return False
            stack.extend((child, depth + 1) for child in item)
        elif isinstance(item, dict):
            stack.extend((child, depth + 1) for child in item.values())
    return True


def _valid_schema(schema: object) -> bool:
    if not isinstance(schema, dict):
        return False
    dialect = schema.get("$schema", "https://json-schema.org/draft/2020-12/schema")
    if not isinstance(dialect, str):
        return False
    uri = dialect.removesuffix("#")
    pair = _meta_validators().get(uri)
    if pair is None:
        return False
    validator, spec = pair
    if not validator.is_valid(schema):
        return False

    # A single meta-schema cannot establish mixed-dialect coverage. Walk
    # schema positions only, leaving examples, constants and defaults alone.
    pending = [schema]
    seen = set()
    while pending:
        current = pending.pop()
        if not isinstance(current, dict) or id(current) in seen:
            continue
        seen.add(id(current))
        declared = current.get("$schema", uri)
        if not isinstance(declared, str) or declared.removesuffix("#") != uri:
            return False
        pending.extend(spec.subresources_of(current))
        if isinstance(current.get("dependencies"), dict):
            pending.extend(child for child in current["dependencies"].values() if isinstance(child, dict))
    return True


def valid_tool_schemas(tools: list[dict[str, object]]) -> bool:
    """Validate once after pagination, outside the incremental read loop."""
    schemas = [tool[key] for tool in tools for key in ("inputSchema", "outputSchema") if key in tool]
    try:
        return _within_budget(schemas) and all(_valid_schema(schema) for schema in schemas)
    except (RecursionError, ValueError, TypeError, OverflowError):
        return False
