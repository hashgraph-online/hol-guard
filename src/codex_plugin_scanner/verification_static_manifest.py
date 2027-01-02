"""Bounded static verification inputs and request-bound native report projection."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import replace
from pathlib import Path
from typing import cast

from .guard.mdm.runtime_request import runtime_answer
from .marketplace_support import (
    extract_marketplace_source,
    load_marketplace_context,
    marketplace_label,
    validate_marketplace_path_requirements,
)
from .path_support import is_safe_relative_path, read_text_file_within_root
from .verification_case import VerificationCase

INTERFACE_REQUIRED_FIELDS = (
    "displayName",
    "shortDescription",
    "developerName",
    "category",
)
_SCHEMA = "guard.scanner-static-verification.v1"
_FEATURE = "native-scanner-static-verification-v1"
_CHUNK_FEATURE = "native-scanner-static-verification-chunks-v1"
_MAX_ROWS = 2048
_MAX_WIRE_BYTES = 1024 * 1024
_DISCOVERY_CODES = {
    'missing "source.source"': "missing_source",
    '"source.source" is unsafe': "unsafe_source",
    'missing "source.path"': "missing_path",
    '"source.path" must start with "./"': "not_dot_relative",
    '"source.path" escapes the repository root': "escapes_root",
}


def _read_json(plugin_dir: Path, path: Path) -> dict[str, object] | list[object] | None:
    try:
        return json.loads(read_text_file_within_root(plugin_dir, path))
    except (json.JSONDecodeError, OSError, UnicodeError, ValueError):
        return None


def _is_safe_relative_asset(plugin_dir: Path, value: str) -> bool:
    return is_safe_relative_path(plugin_dir, value, require_prefix=True, require_exists=True)


def _nonempty(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def _manifest(root: Path) -> tuple[dict[str, object], str]:
    path = root / ".codex-plugin" / "plugin.json"
    if not path.exists():
        return {"state": "missing"}, ""
    data = _read_json(root, path)
    if data is None:
        return {"state": "invalid"}, ""
    if not isinstance(data, dict):
        return {"state": "shape"}, ""
    raw = data.get("interface")
    interface: dict[str, object]
    missing_assets: list[str] = []
    if raw is None:
        interface = {"state": "absent"}
    elif not isinstance(raw, dict):
        interface = {"state": "shape"}
    else:
        capabilities = raw.get("capabilities")
        assets = [raw.get(field) for field in ("composerIcon", "logo")]
        screenshots = raw.get("screenshots")
        if isinstance(screenshots, list):
            assets.extend(screenshots)
        missing_assets = [
            value for value in assets if isinstance(value, str) and value and not _is_safe_relative_asset(root, value)
        ]
        interface = {
            "state": "object",
            "required": [_nonempty(raw.get(field)) for field in INTERFACE_REQUIRED_FIELDS],
            "capabilities": isinstance(capabilities, list)
            and bool(capabilities)
            and all(_nonempty(value) for value in capabilities),
            "assets_complete": not missing_assets,
        }
    return {
        "state": "object",
        "required": [_nonempty(data.get(field)) for field in ("name", "version", "description")],
        "interface": interface,
    }, ", ".join(missing_assets)


def _marketplace(root: Path) -> tuple[dict[str, object], str] | None:
    try:
        context = load_marketplace_context(root)
    except json.JSONDecodeError:
        return {"state": "invalid"}, ""
    except ValueError:
        return {"state": "shape"}, ""
    if context is None:
        return {"state": "missing"}, ""
    plugins = context.payload.get("plugins")
    if not isinstance(plugins, list):
        plugins = []
    rows: list[dict[str, object]] = []
    for plugin in plugins:
        if not isinstance(plugin, dict):
            rows.append({"kind": "not_object"})
            continue
        typed = cast(dict[str, object], plugin)
        if context.legacy:
            source, _ = extract_marketplace_source(typed)
            issue = None if source else "missing_legacy_source"
        else:
            failure = validate_marketplace_path_requirements(context, typed)
            if failure is not None and failure not in _DISCOVERY_CODES:
                return None
            issue = None if failure is None else _DISCOVERY_CODES[failure]
        policy = typed.get("policy")
        rows.append(
            {
                "kind": "object",
                "discovery": issue,
                "policy": {
                    "installation": _nonempty(policy.get("installation")),
                    "authentication": _nonempty(policy.get("authentication")),
                }
                if isinstance(policy, dict)
                else None,
                "category": _nonempty(typed.get("category")),
            }
        )
    return {
        "state": "object",
        "legacy": context.legacy,
        "name": _nonempty(context.payload.get("name")),
        "plugins": rows,
    }, marketplace_label(context)


def _expected_cases(
    manifest: dict[str, object] | None, marketplace: dict[str, object]
) -> list[tuple[str, str, bool, str]]:
    """Bind the native dispositions to the finite observations, not untrusted text."""
    expected: list[tuple[str, str, bool, str]] = []

    def add(component: str, name: str, passed: bool, classification: str) -> None:
        expected.append((component, name, passed, classification))

    if manifest is not None:
        state = manifest["state"]
        if state == "missing":
            add("manifest", "plugin.json exists", False, "missing-manifest")
        elif state == "invalid":
            add("manifest", "plugin.json parses", False, "invalid-json")
        elif state == "shape":
            add("manifest", "plugin.json shape", False, "schema")
        else:
            add("manifest", "plugin.json parses", True, "pass")
            complete = all(cast(list[bool], manifest["required"]))
            add(
                "manifest",
                "required fields",
                complete,
                "pass" if complete else "schema",
            )
            interface = cast(dict[str, object], manifest["interface"])
            if interface["state"] == "absent":
                add("manifest", "interface metadata", True, "optional")
            elif interface["state"] == "shape":
                add("manifest", "interface metadata", False, "schema")
            else:
                complete = all(cast(list[bool], interface["required"]))
                add(
                    "manifest",
                    "interface metadata",
                    complete,
                    "pass" if complete else "schema",
                )
                capabilities = interface["capabilities"] is True
                add(
                    "manifest",
                    "capability enumeration",
                    capabilities,
                    "pass" if capabilities else "schema",
                )
                assets = interface["assets_complete"] is True
                add(
                    "manifest",
                    "interface assets",
                    assets,
                    "pass" if assets else "asset-missing",
                )
    match marketplace["state"]:
        case "missing":
            add("marketplace", "marketplace optional", True, "optional")
        case "invalid":
            add("marketplace", "marketplace manifest parses", False, "invalid-json")
        case "shape":
            add("marketplace", "marketplace manifest shape", False, "schema")
        case _:
            pass_kind = "compatibility" if marketplace["legacy"] else "pass"
            add("marketplace", "marketplace manifest parses", True, pass_kind)
            name_valid = marketplace["name"] is True
            add(
                "marketplace",
                "marketplace name",
                name_valid,
                pass_kind if name_valid else "schema",
            )
            plugins = cast(list[dict[str, object]], marketplace["plugins"])
            add(
                "marketplace",
                "plugins listed",
                bool(plugins),
                "pass" if plugins else "schema",
            )
            if plugins:
                discovery = all(row["kind"] == "object" and row["discovery"] is None for row in plugins)
                policy = True
                for row in plugins:
                    if row["kind"] != "object":
                        continue
                    fields = cast(dict[str, bool] | None, row["policy"])
                    policy = policy and bool(
                        fields and fields["installation"] and fields["authentication"] and row["category"]
                    )
                add(
                    "marketplace",
                    "discovery simulation",
                    discovery,
                    pass_kind if discovery else "schema",
                )
                add(
                    "marketplace",
                    "policy metadata",
                    policy,
                    pass_kind if policy else "schema",
                )
    return expected


def _project_chunk(
    manifest: dict[str, object] | None,
    marketplace: dict[str, object],
    offset: int,
    assets: str,
    label: str,
    deadline: float,
) -> list[VerificationCase] | None:
    wire = json.dumps(
        {"schema": _SCHEMA, "manifest": manifest, "marketplace": marketplace, "marketplace_offset": offset},
        separators=(",", ":"),
    )
    if len(wire.encode("ascii")) > _MAX_WIRE_BYTES:
        return None
    names = _expected_cases(manifest, marketplace)
    selected = False

    def prepare() -> str:
        nonlocal selected
        selected = True
        return wire

    reply = runtime_answer(
        _FEATURE,
        "scanner-static-verification",
        prepare,
        deadline=deadline,
        status_timeout_seconds=20.0,
        output_limit=1024 * 1024,
        bounded_input=True,
        allow_bundled_helper=True,
        extra_features=(_CHUNK_FEATURE,),
        reject_duplicate_reply_keys=True,
    )
    if (
        not selected
        or reply is None
        or set(reply) != {"schema", "request_sha256", "cases"}
        or reply["schema"] != _SCHEMA
        or reply["request_sha256"] != hashlib.sha256(wire.encode("ascii")).hexdigest()
        or not isinstance(reply["cases"], list)
        or len(reply["cases"]) != len(names)
    ):
        return None
    cases: list[VerificationCase] = []
    for raw, (component, name, expected_pass, expected_kind) in zip(
        cast(list[object], reply["cases"]), names, strict=True
    ):
        if not isinstance(raw, dict):
            return None
        row = cast(dict[str, object], raw)
        if (
            set(row) != {"component", "name", "passed", "classification", "message"}
            or row["component"] != component
            or row["name"] != name
            or not isinstance(row["passed"], bool)
            or row["passed"] != expected_pass
            or not isinstance(row["classification"], str)
            or row["classification"] != expected_kind
            or row["classification"]
            not in (
                "pass",
                "optional",
                "compatibility",
                "schema",
                "invalid-json",
                "asset-missing",
                "missing-manifest",
            )
            or row["passed"] != (row["classification"] in ("pass", "optional", "compatibility"))
            or not isinstance(row["message"], str)
        ):
            return None
        message = row["message"]
        if name == "interface assets" and row["classification"] == "asset-missing":
            if message != "Missing or unsafe interface assets: {assets}" or not assets:
                return None
            message = message.replace("{assets}", assets)
        elif component == "marketplace" and "{marketplace}" in message:
            templates = {
                ("marketplace manifest parses", "pass"): "{marketplace} is valid JSON",
                (
                    "marketplace manifest parses",
                    "compatibility",
                ): "{marketplace} is valid JSON (legacy compatibility mode)",
                (
                    "marketplace name",
                    "schema",
                ): '{marketplace} must declare a string "name"',
            }
            if message != templates.get((name, expected_kind)) or not label:
                return None
            message = message.replace("{marketplace}", label)
        elif "{" in message or "}" in message:
            return None
        cases.append(VerificationCase(component, name, row["passed"], message, row["classification"]))
    return cases


def project_static_verification(root: Path, *, include_manifest: bool) -> list[VerificationCase]:
    def unavailable() -> list[VerificationCase]:
        return [
            VerificationCase(
                component,
                "native static verification",
                False,
                "Static verification was unavailable",
                "unavailable",
            )
            for component in (("manifest", "marketplace") if include_manifest else ("marketplace",))
        ]

    try:
        manifest, assets = _manifest(root) if include_manifest else (None, "")
        market = _marketplace(root)
        if market is None:
            return unavailable()
        marketplace, label = market
        plugins = marketplace.get("plugins")
        if not isinstance(plugins, list) or len(plugins) <= _MAX_ROWS:
            cases = _project_chunk(manifest, marketplace, 0, assets, label, time.monotonic() + 25.0)
            return cases if cases is not None else unavailable()

        # Each native receipt carries global plugin indices. Merge only the
        # rendered report messages in their original order; no Python verdict
        # engine or fallback is consulted.
        chunks = (len(plugins) + _MAX_ROWS - 1) // _MAX_ROWS
        # Reserve a full bounded execution window for each chunk. A slow
        # earlier receipt must not consume the next chunk's budget.
        deadline = time.monotonic() + 25.0 + 25.0 * chunks
        combined: list[VerificationCase] | None = None
        issues: dict[str, list[str]] = {"discovery simulation": [], "policy metadata": []}
        for start in range(0, len(plugins), _MAX_ROWS):
            chunk = {**marketplace, "plugins": plugins[start : start + _MAX_ROWS]}
            now = time.monotonic()
            if now >= deadline:
                return unavailable()
            cases = _project_chunk(
                manifest if start == 0 else None,
                chunk,
                start,
                assets,
                label,
                min(deadline, now + 25.0),
            )
            if cases is None:
                return unavailable()
            if combined is None:
                combined = cases
            for case in cases:
                if case.name in issues and not case.passed:
                    issues[case.name].append(case.message)
        assert combined is not None
        return [
            replace(case, passed=False, classification="schema", message="; ".join(issues[case.name]))
            if issues.get(case.name)
            else case
            for case in combined
        ]
    except (OSError, RuntimeError, ValueError, TypeError):
        return unavailable()
