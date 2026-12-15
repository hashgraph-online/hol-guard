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
    from jsonschema import Draft4Validator, Draft6Validator, Draft7Validator, Draft201909Validator, Draft202012Validator

    bundled = (Draft4Validator, Draft6Validator, Draft7Validator, Draft201909Validator, Draft202012Validator)
    # Only evaluate the bundled meta-schema. Tool references, formats and
    # patterns are data, never instructions to fetch or execute anything.
    return {cls.ID_OF(cls.META_SCHEMA).removesuffix("#"): cls(cls.META_SCHEMA) for cls in bundled}


def valid_tool_schemas(tools: list[dict[str, object]]) -> bool:
    """Validate once after pagination, outside the incremental read loop."""
    for tool in tools:
        for key in ("inputSchema", "outputSchema"):
            if key not in tool:
                continue
            schema = tool[key]
            if not isinstance(schema, dict):
                return False
            dialect = schema.get("$schema", "https://json-schema.org/draft/2020-12/schema")
            if not isinstance(dialect, str):
                return False
            try:
                validator = _meta_validators().get(dialect.removesuffix("#"))
                if validator is None or not validator.is_valid(schema):
                    return False
            except (RecursionError, ValueError, TypeError, OverflowError):
                return False
    return True
