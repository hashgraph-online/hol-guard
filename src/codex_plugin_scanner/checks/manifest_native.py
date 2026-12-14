"""Snapshot and transport for the native Codex scanner manifest category."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import cast

from ..guard.mdm.runtime_request import runtime_answer
from ..models import CheckResult, Finding, Severity
from .manifest_support import (
    INTERFACE_ASSET_FIELDS,
    INTERFACE_METADATA_FIELDS,
    INTERFACE_URL_FIELDS,
    RECOMMENDED_FIELDS,
    interface_asset_paths,
    safe_manifest_path,
)

_REQUEST_SCHEMA = "guard-scanner-manifest-validation-request.v1"
_RESULT_SCHEMA = "guard-scanner-manifest-validation-result.v1"
_REQUEST_LIMIT = 512 * 1024
_RESULT_LIMIT = 2 * 1024 * 1024
_PATH_FACT_LIMIT = 4096
_TIMEOUT_SECONDS = 5.0
_INTERFACE_FIELDS = (
    *INTERFACE_ASSET_FIELDS,
    *INTERFACE_METADATA_FIELDS,
    *INTERFACE_URL_FIELDS,
    "brandColor",
    "capabilities",
    "defaultPrompt",
    "screenshots",
)
_FIELDS = ("name", "version", "description", "interface", "skills", "apps", *RECOMMENDED_FIELDS)


class NativeManifestValidationError(RuntimeError):
    """A selected native scanner could not return the manifest check results."""


def _wire_object(manifest: dict[str, object]) -> dict[str, object]:
    fields = {key: manifest[key] for key in _FIELDS if key in manifest}
    author = fields.get("author")
    if isinstance(author, dict):
        fields["author"] = {"name": author.get("name")}
    interface = fields.get("interface")
    if isinstance(interface, dict):
        # The difference between an empty and a nonempty object is observable,
        # even when all of the object's keys are outside the manifest rubric.
        fields["interface"] = {key: interface[key] for key in _INTERFACE_FIELDS if key in interface} or (
            {"_has_fields": True} if interface else {}
        )
    return fields


def _path_facts(plugin_dir: Path, manifest: dict[str, object]) -> list[dict[str, object]] | None:
    interface = manifest.get("interface")
    paths: dict[tuple[str, bool], None] = {}
    if isinstance(interface, dict):
        for field in INTERFACE_ASSET_FIELDS:
            value = interface.get(field)
            if isinstance(value, str):
                paths[value, True] = None
        paths.update(((path, True), None) for path in interface_asset_paths(interface.get("screenshots")))
    skills = manifest.get("skills")
    if isinstance(skills, str):
        paths[skills, False] = None
    paths.update(((path, False), None) for path in interface_asset_paths(manifest.get("apps")))
    if len(paths) > _PATH_FACT_LIMIT:
        return None
    return [
        {
            "path": path,
            "require_exists": require_exists,
            "allowed": safe_manifest_path(plugin_dir, path, require_exists=require_exists)
            and (not require_exists or (plugin_dir / path).exists()),
        }
        for path, require_exists in paths
    ]


def _request(plugin_dir: Path) -> str | None:
    path = plugin_dir / ".codex-plugin" / "plugin.json"
    exists = path.exists()
    try:
        with path.open("r", encoding="utf-8") as handle:
            raw = handle.read(_REQUEST_LIMIT + 1)
        if len(raw) > _REQUEST_LIMIT:
            return None
        parsed = cast(object, json.loads(raw))
    except RecursionError:
        return None
    except (OSError, ValueError):
        valid_json = False
        manifest = None
    else:
        valid_json = True
        manifest = cast(dict[str, object], parsed) if isinstance(parsed, dict) else None
    path_facts = _path_facts(plugin_dir, manifest) if manifest is not None else []
    if path_facts is None:
        return None
    version = str(manifest.get("version", "")) if manifest is not None else ""
    # Carry the interpreter's Unicode Decimal_Number facts without taking a
    # dependency on a second Unicode table. Rust owns the version grammar.
    decimal = version if version.isascii() else "".join("0" if c.isdecimal() else c for c in version)
    try:
        wire = json.dumps(
            {
                "schema": _REQUEST_SCHEMA,
                "exists": exists,
                "valid_json": valid_json,
                "object": _wire_object(manifest) if manifest is not None else None,
                "rendered_name": str(manifest.get("name", "")) if manifest is not None else "",
                "rendered_version": version,
                "decimal_version": decimal,
                "path_facts": path_facts,
            },
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )
        return wire if len(wire.encode("utf-8")) <= _REQUEST_LIMIT else None
    except (TypeError, ValueError, RecursionError):
        return None


def _finding(row: object) -> Finding:
    if not isinstance(row, dict):
        raise NativeManifestValidationError("Invalid native manifest finding.")
    values = cast(dict[str, object], row)
    if set(values) != {
        "rule_id",
        "severity",
        "category",
        "title",
        "description",
        "remediation",
        "file_path",
        "line_number",
        "source",
    } or not all(isinstance(v, str) for k, v in values.items() if k != "line_number"):
        raise NativeManifestValidationError("Invalid native manifest finding.")
    if values["line_number"] is not None:
        raise NativeManifestValidationError("Invalid native manifest finding location.")
    strings = cast(dict[str, str], values)
    try:
        severity = Severity(strings["severity"])
    except ValueError as exc:
        raise NativeManifestValidationError("Invalid native manifest finding severity.") from exc
    return Finding(
        rule_id=strings["rule_id"],
        severity=severity,
        category=strings["category"],
        title=strings["title"],
        description=strings["description"],
        remediation=strings["remediation"],
        file_path=strings["file_path"],
        source=strings["source"],
    )


def _check(row: object) -> CheckResult:
    if not isinstance(row, dict):
        raise NativeManifestValidationError("Invalid native manifest check.")
    values = cast(dict[str, object], row)
    if set(values) != {"name", "passed", "points", "max_points", "message", "findings", "applicable", "completed"}:
        raise NativeManifestValidationError("Invalid native manifest check.")
    name, message, findings = values["name"], values["message"], values["findings"]
    if not isinstance(name, str) or not isinstance(message, str) or not isinstance(findings, list):
        raise NativeManifestValidationError("Invalid native manifest check.")
    if any(type(values[k]) is not bool for k in ("passed", "applicable", "completed")):
        raise NativeManifestValidationError("Invalid native manifest check flags.")
    if any(type(values[k]) is not int for k in ("points", "max_points")):
        raise NativeManifestValidationError("Invalid native manifest check points.")
    return CheckResult(
        name=name,
        message=message,
        findings=tuple(_finding(x) for x in cast(list[object], findings)),
        passed=cast(bool, values["passed"]),
        applicable=cast(bool, values["applicable"]),
        completed=cast(bool, values["completed"]),
        points=cast(int, values["points"]),
        max_points=cast(int, values["max_points"]),
    )


def native_manifest_checks(plugin_dir: Path) -> tuple[CheckResult, ...] | None:
    dispatched = False

    def mark_dispatched() -> None:
        nonlocal dispatched
        dispatched = True

    response = runtime_answer(
        "native-scanner-manifest-validation-v1",
        "scanner-manifest-validation",
        lambda: _request(plugin_dir),
        output_limit=_RESULT_LIMIT + 1,
        deadline=time.monotonic() + _TIMEOUT_SECONDS,
        on_dispatch=mark_dispatched,
    )
    if response is None:
        if dispatched:
            raise NativeManifestValidationError("The selected runtime did not return manifest checks.")
        return None
    if response == {"schema": _RESULT_SCHEMA, "result": "output_limit"}:
        return None
    checks = response.get("checks")
    if set(response) != {"schema", "checks"} or response.get("schema") != _RESULT_SCHEMA:
        raise NativeManifestValidationError("Invalid native manifest response.")
    if not isinstance(checks, list) or len(checks) != 9:
        raise NativeManifestValidationError("Invalid native manifest response.")
    return tuple(_check(row) for row in cast(list[object], checks))


def run_manifest_checks(plugin_dir: Path) -> tuple[CheckResult, ...]:
    checks = native_manifest_checks(plugin_dir)
    if checks is not None:
        return checks
    from .manifest import run_manifest_checks as legacy_manifest_checks

    return legacy_manifest_checks(plugin_dir)
