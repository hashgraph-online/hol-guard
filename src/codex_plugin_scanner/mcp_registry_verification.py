"""Offline verification for standalone MCP Registry declarations."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import TYPE_CHECKING, TypeAlias, cast

from .ecosystems.mcp import read_mcp_manifest
from .path_support import path_entry_exists
from .verification_case import VerificationCase, VerificationResult

if TYPE_CHECKING:
    from jsonschema import Draft7Validator

_SCHEMA_HOST = "https://static.modelcontextprotocol.io/schemas"
_VERSIONS = ("2025-07-09", "2025-09-29", "2025-12-11")
_SCHEMA_VERSIONS = {f"{_SCHEMA_HOST}/{version}/server.schema.json": version for version in _VERSIONS}
_DEFAULT_SCHEMA = f"{_SCHEMA_HOST}/{_VERSIONS[-1]}/server.schema.json"
_DISPLAY_FIELDS = {
    "description",
    "icons",
    "name",
    "packages",
    "remotes",
    "repository",
    "title",
    "version",
    "websiteUrl",
}
_JsonValue: TypeAlias = str | int | float | bool | None | list["_JsonValue"] | dict[str, "_JsonValue"]


@lru_cache(maxsize=len(_VERSIONS))
def _validator(version: str) -> Draft7Validator:
    from jsonschema import Draft7Validator, FormatChecker
    from referencing import Registry
    from rfc3986_validator import validate_rfc3986

    def is_uri(value: object) -> bool:
        return not isinstance(value, str) or bool(validate_rfc3986(value))

    format_checker = FormatChecker(formats=())
    format_checker.checks("uri")(is_uri)
    schema_dir = files("codex_plugin_scanner") / "guard" / "schemas" / "mcp_registry"
    resource = schema_dir / f"{version}.json"
    return Draft7Validator(
        json.loads(resource.read_text(encoding="utf-8")),
        registry=Registry(),
        format_checker=format_checker,
    )


def _check_registry_manifest(root: Path, path: Path) -> VerificationCase:
    manifest, readable = read_mcp_manifest(root, path)
    check = "MCP Registry manifest"
    if not readable:
        return VerificationCase("manifest", check, False, "Cannot read server.json as bounded JSON", "invalid-json")
    schema = manifest.get("$schema", _DEFAULT_SCHEMA)
    version = _SCHEMA_VERSIONS.get(schema) if isinstance(schema, str) else None
    if version is None:
        return VerificationCase("manifest", check, False, "The declared MCP Registry schema is unsupported", "schema")
    try:
        validator = _validator(version)
    except (OSError, ValueError, KeyError):
        return VerificationCase(
            "manifest", check, False, "The bundled MCP Registry schema is unavailable", "unavailable"
        )
    # read_mcp_manifest parses plain JSON without object hooks.
    error = next(validator.iter_errors(cast("dict[str, _JsonValue]", manifest)), None)
    if error is not None:
        field = next(iter(error.absolute_path), None)
        detail = f" ({field})" if field in _DISPLAY_FIELDS else ""
        return VerificationCase(
            "manifest", check, False, f"server.json does not match schema {version}{detail}", "schema"
        )
    return VerificationCase("manifest", check, True, f"server.json matches the bundled {version} schema")


def verify_registry_manifest(root: Path, *, online: bool, behavior: bool) -> VerificationResult | None:
    path = root / "server.json"
    if not path_entry_exists(path):
        return None
    cases = [_check_registry_manifest(root, path)]
    if online or behavior:
        cases.append(
            VerificationCase(
                "mcp",
                "Registry runtime verification",
                False,
                "Runtime probes require an approved endpoint or an installed server configuration",
                "unavailable",
            )
        )
    return VerificationResult(verify_pass=all(case.passed for case in cases), cases=tuple(cases), workspace=str(root))
