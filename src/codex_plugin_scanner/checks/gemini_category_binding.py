"""Bind Gemini native results to the complete ordered finite observations."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, cast

from .category_observed_binding import CheckBinding, FindingBinding
from .ecosystem_common import SEMVER_RE


_METADATA = {
    "GEMINI_FIELD_MISSING_NAME": ('Gemini field "name" missing', 'Add "name" to gemini-extension.json.'),
    "GEMINI_FIELD_MISSING_VERSION": ('Gemini field "version" missing', 'Add "version" to gemini-extension.json.'),
    "GEMINI_VERSION_BAD_SEMVER": (
        "Gemini extension version is not semver",
        "Update gemini-extension.json version to semver.",
    ),
    "GEMINI_COMMAND_TOML_INVALID": ("Gemini command TOML is invalid", "Fix TOML syntax in the command file."),
    "GEMINI_CONTEXT_FILE_UNSAFE": (
        "Gemini context file path is unsafe",
        "Use a relative in-repository path for contextFileName.",
    ),
    "GEMINI_CONTEXT_FILE_MISSING": (
        "Gemini context file is missing",
        "Add the context file or remove contextFileName.",
    ),
    "GEMINI_MCP_SERVERS_INVALID": (
        "Gemini mcpServers must be an object",
        "Update mcpServers to an object in gemini-extension.json.",
    ),
    "GEMINI_EXCLUDE_TOOLS_INVALID": (
        "Gemini excludeTools must be an array of strings",
        "Fix excludeTools in gemini-extension.json.",
    ),
    "GEMINI_HOOKS_UNCHECKED": (
        "Gemini hook coverage is incomplete",
        "Use the Gemini CLI hook schema in a readable file inside the extension.",
    ),
    "MCP_REMOTE_URL_INSECURE": (
        "MCP remote transport uses an insecure URL",
        "Use HTTPS and keep credentials out of URLs. Reserve HTTP for localhost.",
    ),
}


def _finding_binding(rule: str, path: str, description: str) -> FindingBinding:
    title, remediation = _METADATA[rule]
    return FindingBinding(rule, path, description, title, remediation)


def gemini_bindings(facts: dict[str, object], slots: Sequence[str]) -> tuple[CheckBinding, ...]:
    # Only the finite request built by GeminiObservation reaches this binder.
    f = cast(dict[str, Any], facts)
    fields: list[FindingBinding] = []
    missing: list[str] = []
    commands: list[FindingBinding] = []
    context: list[FindingBinding] = []

    def manifest(rule: str, description: str) -> FindingBinding:
        return _finding_binding(rule, slots[0], description)

    for field, present in (("name", f["name_present"]), ("version", f["decimal_version"] is not None)):
        if not present:
            missing.append(field)
            fields.append(
                manifest(
                    f"GEMINI_FIELD_MISSING_{field.upper()}",
                    f'Gemini extension manifest requires a "{field}" string.',
                )
            )
    version = f["decimal_version"]
    if version is not None and not SEMVER_RE.match(version):
        missing.append("version-semver")
        fields.append(
            manifest(
                "GEMINI_VERSION_BAD_SEMVER",
                f'Gemini extension version "{slots[2]}" should match X.Y.Z.',
            )
        )
    for index, valid in enumerate(f["command_valid"]):
        if not valid:
            path = slots[index + 4]
            commands.append(_finding_binding("GEMINI_COMMAND_TOML_INVALID", path, f"{path} is not valid TOML."))
    if f["context"] == "unsafe":
        context.append(
            manifest(
                "GEMINI_CONTEXT_FILE_UNSAFE",
                f'contextFileName must stay within the repository root; received "{slots[3]}".',
            )
        )
    elif f["context"] == "missing":
        context.append(
            manifest(
                "GEMINI_CONTEXT_FILE_MISSING",
                f'contextFileName points to "{slots[3]}", but that file is missing.',
            )
        )
    if f["mcp"] == "invalid":
        context.append(
            manifest(
                "GEMINI_MCP_SERVERS_INVALID",
                "The mcpServers field should be a JSON object keyed by server name.",
            )
        )
    if not f["exclude_tools_valid"]:
        context.append(
            manifest(
                "GEMINI_EXCLUDE_TOOLS_INVALID",
                "excludeTools should list command names as string values.",
            )
        )
    fields_message = (
        f"Gemini manifest issues: {', '.join(missing)}" if missing else "Gemini manifest has required fields."
    )
    if not f["command_valid"]:
        command_message = "No Gemini command TOML files detected."
    elif commands:
        labels = [slots[index + 4] for index, valid in enumerate(f["command_valid"]) if not valid]
        command_message = f"Invalid Gemini command TOML files: {', '.join(labels[:3])}"
    else:
        command_message = "Gemini command TOML files parse successfully."
    context_message = (
        f"Gemini manifest context/MCP issues: {len(context)}"
        if context
        else "Gemini context and MCP fields are valid."
    )
    checks = (
        CheckBinding(tuple(fields), message=fields_message),
        CheckBinding(tuple(commands), message=command_message, applicable=bool(f["command_valid"])),
        CheckBinding(tuple(context), message=context_message),
    )
    if f["hooks_incomplete"]:
        checks += (
            CheckBinding(
                (
                    _finding_binding(
                        "GEMINI_HOOKS_UNCHECKED",
                        slots[1],
                        "The hook file is unreadable, malformed, or contains unsupported declarations.",
                    ),
                ),
                message="Gemini extension hook declarations could not be fully checked",
                completed=False,
            ),
        )
    if f["mcp"] == "object":
        remote = tuple(
            manifest(
                "MCP_REMOTE_URL_INSECURE",
                f"Remote endpoint declaration {index + 1} requires a valid HTTPS or loopback HTTP URL.",
            )
            for index, valid in enumerate(f["transport_hardened"])
            if not valid
        )
        if not f["transport_hardened"]:
            message = "The configuration declares no remote MCP URLs."
        elif remote:
            message = f"Insecure or invalid MCP remote URL declarations: {len(remote)}."
        else:
            message = "Remote MCP URLs use hardened transports or stay on loopback for local development."
        checks += (CheckBinding(remote, message=message, applicable=bool(f["transport_hardened"])),)
    return checks
