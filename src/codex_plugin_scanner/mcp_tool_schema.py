"""Check discovered tool definitions against bundled JSON Schema dialects."""

from __future__ import annotations

from functools import lru_cache
from urllib.parse import unquote


class SchemaAnalyzerUnavailableError(RuntimeError):
    """The scanner could not load its bundled validators or URI format checks."""


def has_tool_schema(tool: object, *, modern: bool) -> bool:
    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"].strip():
        return False
    if not all(isinstance(tool.get(key, ""), str) for key in ("description", "title")):
        return False
    if not isinstance(tool.get("_meta", {}), dict) or not isinstance(tool.get("execution", {}), dict):
        return False
    hints = tool.get("annotations", {})
    if not isinstance(hints, dict) or not isinstance(hints.get("title", ""), str):
        return False
    for key in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
        if key in hints and type(hints[key]) is not bool:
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


def _local_target(
    root: dict[str, object], reference: str, children: dict[int, set[int]], resources: set[int]
) -> tuple[object, dict[str, object]]:
    # Resolve only same-resource JSON pointers. Do not load external documents.
    fragment = unquote(reference[1:], errors="strict")
    current: object = root
    resource = root
    parent = id(root)
    for token in fragment[1:].split("/"):
        if "~" in token.replace("~0", "").replace("~1", ""):
            return None, resource
        if isinstance(current, dict):
            current = current.get(token.replace("~1", "/").replace("~0", "~"))
        elif isinstance(current, list) and token.isascii() and token.isdecimal():
            index = int(token)
            if str(index) != token or index >= len(current):
                return None, resource
            current = current[index]
        else:
            return None, resource
        # Only cross schema edges on this path. A different pointer may
        # separately validate a schema embedded in an annotation or extension.
        if isinstance(current, dict) and parent in children and id(current) in children[parent]:
            parent = id(current)
            if parent in resources:
                resource = current
    return current, resource


def _valid_schema(schema: object) -> bool:
    if not isinstance(schema, dict):
        return False
    dialect = schema.get("$schema", "https://json-schema.org/draft/2020-12/schema")
    if not isinstance(dialect, str):
        return False
    uri = dialect.removesuffix("#")
    try:
        validators = _meta_validators()
    except (ImportError, KeyError) as exc:
        raise SchemaAnalyzerUnavailableError from exc
    pair = validators.get(uri)
    if pair is None:
        return False
    validator, spec = pair
    if not validator.is_valid(schema):
        return False

    # A single meta-schema cannot establish mixed-dialect coverage. Walk
    # schema positions only, leaving examples, constants and defaults alone.
    pending = [(schema, schema)]
    # Traverse declared subresources before following pointers so a reference
    # cannot override the scope of a nested resource with its own identifier.
    references = []
    children: dict[int, set[int]] = {}
    resources: set[int] = set()
    validated = {id(schema)}
    seen = set()
    while pending or references:
        if not pending:
            root, pointer = references.pop()
            target, scope = _local_target(root, pointer, children, resources)
            if id(target) not in validated:
                if not validator.is_valid(target):
                    return False
                validated.add(id(target))
            if isinstance(target, dict):
                pending.append((target, scope))
            continue
        current, resource = pending.pop()
        key = (id(current), id(resource))
        if key in seen:
            continue
        seen.add(key)
        if len(seen) > 8192:
            return False
        declared = current.get("$schema", uri)
        if not isinstance(declared, str) or declared.removesuffix("#") != uri:
            return False
        identifier = spec.id_of(current)
        if identifier and not identifier.startswith("#"):
            resource = current
            resources.add(id(current))
        reference = current.get("$ref")
        if isinstance(reference, str) and reference.startswith(("#/", "#%2F", "#%2f")):
            references.append((resource, reference))
        nested = [child for child in spec.subresources_of(current) if isinstance(child, dict)]
        if isinstance(current.get("dependencies"), dict):
            nested.extend(child for child in current["dependencies"].values() if isinstance(child, dict))
        children[id(current)] = {id(child) for child in nested}
        pending.extend((child, resource) for child in nested)
    return True


def valid_tool_schemas(tools: list[dict[str, object]]) -> bool:
    """Validate once after pagination, outside the incremental read loop."""
    schemas = [tool[key] for tool in tools for key in ("inputSchema", "outputSchema") if key in tool]
    try:
        return _within_budget(schemas) and all(_valid_schema(schema) for schema in schemas)
    except (RecursionError, ValueError, TypeError, OverflowError):
        return False
