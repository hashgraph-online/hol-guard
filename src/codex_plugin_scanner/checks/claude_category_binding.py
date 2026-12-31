"""Bind Claude native results to the complete ordered finite observations."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from typing import Any, cast

from .category_observed_binding import CheckBinding, FindingBinding

_METADATA = {
    "CLAUDE_MANIFEST_MISSING": (
        "Claude manifest is missing",
        "Add .claude-plugin/plugin.json or .claude-plugin/marketplace.json.",
    ),
    "CLAUDE_VERSION_INVALID_TYPE": (
        "Claude plugin version must be a string",
        "Use a string version or omit the version field.",
    ),
    "CLAUDE_FIELD_MISSING_NAME": ('Claude field "name" is missing', 'Add "name" to the Claude manifest.'),
    "CLAUDE_MARKETPLACE_COMPONENTS_CONFLICT": (
        "Claude marketplace entry conflicts with plugin.json",
        "Move the declarations to plugin.json or enable strict mode for the entry.",
    ),
    "CLAUDE_MARKETPLACE_HOOKS_INVALID": (
        "Claude marketplace hooks must use event arrays",
        "Declare hook matchers inline or move the hook file into the plugin manifest.",
    ),
    "CLAUDE_MARKETPLACE_PLUGINS_MISSING": (
        "Claude marketplace plugins array missing",
        'Add "plugins": [] to .claude-plugin/marketplace.json.',
    ),
    "CLAUDE_MARKETPLACE_STRICT_INVALID": (
        "Claude marketplace plugin strict mode is invalid",
        'Set "strict": true or false on the plugin entry, or omit it to default to true.',
    ),
    "CLAUDE_PATH_NOT_RELATIVE": (
        "Claude path is not relative",
        'Use "./" relative paths for Claude plugin components.',
    ),
    "CLAUDE_HOOKS_UNCHECKED": (
        "Claude hooks were not checked",
        "Use a small, regular UTF-8 JSON file inside the plugin directory.",
    ),
    "CLAUDE_HOOKS_INVALID": (
        "Claude hooks file has an invalid structure",
        "Put the event map inside the hooks property and use an array for each event.",
    ),
    "CLAUDE_SKILL_UNCHECKED": (
        "Claude SKILL.md was not checked",
        "Use a small, regular UTF-8 SKILL.md file inside the plugin directory.",
    ),
    "CLAUDE_SKILL_FRONTMATTER_INVALID": (
        "Claude SKILL.md frontmatter is invalid",
        "Add YAML frontmatter with at least name and description.",
    ),
}


def _finding_binding(rule: str, path: str, description: str) -> FindingBinding:
    title, remediation = _METADATA[rule]
    if rule == "CLAUDE_MARKETPLACE_STRICT_INVALID" and description.startswith('Claude Code defines "strict"'):
        title = "Claude marketplace strict mode is not a root field"
        remediation = (
            'Remove root-level "strict". Set boolean "strict" on a plugin entry, or omit it to default to true.'
        )
    elif rule == "CLAUDE_HOOKS_UNCHECKED" and description.startswith("The scanner could not safely inspect"):
        remediation = "Use a regular hooks/hooks.json file inside the plugin directory."
    return FindingBinding(rule, path, description, title, remediation)


def _package_bindings(p: dict[str, Any], slots: Sequence[str]) -> tuple[CheckBinding, ...]:
    # This mapping is produced locally by prepare_claude_facts, never by IPC.
    def finding(rule: str, location: int, description: str) -> FindingBinding:
        return _finding_binding(rule, slots[location], description)

    manifest: list[FindingBinding] = []
    fields: list[FindingBinding] = []
    marketplace: list[FindingBinding] = []
    paths: list[FindingBinding] = []
    manifest_location = p["manifest_location"]
    marketplace_location = p["marketplace_location"]
    if not p["exists"]:
        manifest.append(
            finding(
                "CLAUDE_MANIFEST_MISSING",
                manifest_location,
                "The scanner could not find a plugin manifest or a local marketplace declaration.",
            )
        )
    if p["version_shape"] == "other":
        fields.append(
            finding(
                "CLAUDE_VERSION_INVALID_TYPE",
                manifest_location,
                "Claude Code expects a string when a manifest sets a version.",
            )
        )
    elif not p["name_nonempty_text"]:
        fields.append(
            finding(
                "CLAUDE_FIELD_MISSING_NAME",
                manifest_location,
                'The Claude manifest requires a non-empty "name" string.',
            )
        )
    if p["marketplace"]:
        if p["plugins_strict"] is None:
            marketplace.append(
                finding(
                    "CLAUDE_MARKETPLACE_PLUGINS_MISSING",
                    marketplace_location,
                    'The Claude marketplace manifest must include a top-level "plugins" array.',
                )
            )
        if p["root_strict_present"]:
            marketplace.append(
                finding(
                    "CLAUDE_MARKETPLACE_STRICT_INVALID",
                    marketplace_location,
                    'Claude Code defines "strict" on each plugins[] entry, not at the marketplace root.',
                )
            )
        for index, strict in enumerate(p["plugins_strict"] or ()):
            if strict == "other":
                marketplace.append(
                    finding(
                        "CLAUDE_MARKETPLACE_STRICT_INVALID",
                        marketplace_location,
                        f'plugins[{index}] "strict" must be a boolean when present.',
                    )
                )
    elif (entry := p["entry"]) is not None:
        index = entry["index"]
        if entry["conflicts"] is not None:
            marketplace.append(
                finding(
                    "CLAUDE_MARKETPLACE_COMPONENTS_CONFLICT",
                    entry["location"],
                    f"Claude Code cannot load plugins[{index}] with strict mode disabled and "
                    f"these component fields present: {slots[entry['conflicts']]}.",
                )
            )
        if entry["hooks_invalid"]:
            marketplace.append(
                finding(
                    "CLAUDE_MARKETPLACE_HOOKS_INVALID",
                    entry["location"],
                    f"Claude Code expects plugins[{index}].hooks to be an inline object "
                    "mapping events to matcher arrays.",
                )
            )
    for path in p["paths"]:
        if path["shape"] == "other":
            paths.append(
                finding(
                    "CLAUDE_PATH_NOT_RELATIVE",
                    manifest_location,
                    f'The value of "{path["field"]}" does not start with "./".',
                )
            )
    if p["entry_suffix"] is not None:
        suffix = f" Check plugins[{p['entry_suffix']}] in the marketplace manifest."
        for rows in (manifest, fields, paths):
            for index, row in enumerate(rows):
                rows[index] = replace(row, description=row.description + suffix)
    if p["marketplace"]:
        if p["plugins_strict"] is None:
            marketplace_message = 'Claude marketplace must include a "plugins" array.'
        elif marketplace:
            marketplace_message = 'Claude marketplace "strict" must be a per-plugin boolean when present.'
        else:
            marketplace_message = "Claude marketplace shape is valid."
    elif marketplace:
        marketplace_message = "The Claude marketplace entry has conflicting or unsupported fields."
    else:
        marketplace_message = "Not a Claude marketplace package."
    fields_message = "Claude required fields are present."
    if p["version_shape"] == "other":
        fields_message = "The optional Claude version must be a string."
    elif not p["name_nonempty_text"]:
        fields_message = "Missing required Claude fields: name"
    invalid_fields = [path["field"] for path in p["paths"] if path["shape"] == "other"]
    paths_message = (
        f"Non-relative Claude paths found: {', '.join(invalid_fields[:3])}"
        if invalid_fields
        else "Claude custom paths use ./ relative form."
    )
    checks = (
        CheckBinding(tuple(manifest), message="Claude manifest found" if p["exists"] else "Claude manifest missing"),
        CheckBinding(tuple(fields), message=fields_message),
        CheckBinding(tuple(marketplace), message=marketplace_message, applicable=p["marketplace"] or bool(marketplace)),
        CheckBinding(tuple(paths), message=paths_message),
    )
    if (components := p["components"]) is not None:
        checks += (_component_binding(components, slots),)
    return checks


def _component_binding(c: dict[str, Any], slots: Sequence[str]) -> CheckBinding:
    findings: list[FindingBinding] = []

    def add(rule: str, location: int, description: str) -> None:
        findings.append(_finding_binding(rule, slots[location], description))

    unchecked = c["default_unchecked"]
    if unchecked:
        add(
            "CLAUDE_HOOKS_UNCHECKED",
            c["default_location"],
            "The scanner could not safely inspect the plugin's default hook configuration.",
        )
    for hook in c["hooks"]:
        if hook["shape"] == "unreadable":
            unchecked = True
            add(
                "CLAUDE_HOOKS_UNCHECKED",
                hook["location"],
                "The scanner could not read the hook configuration as a bounded UTF-8 file.",
            )
        elif hook["shape"] != "event_object" or hook["events"] != hook["arrays"]:
            add(
                "CLAUDE_HOOKS_INVALID",
                hook["location"],
                "Hook files need a top-level hooks object mapping events to matcher arrays.",
            )
    for skill in c["skills"]:
        if not skill["read"]:
            unchecked = True
            add(
                "CLAUDE_SKILL_UNCHECKED",
                skill["location"],
                "The scanner could not read the skill as a bounded UTF-8 file.",
            )
        elif not all(skill[field] for field in ("opening", "closing", "name", "description")):
            add(
                "CLAUDE_SKILL_FRONTMATTER_INVALID",
                skill["location"],
                f"{slots[skill['location']]} is missing name/description frontmatter.",
            )
    message = (
        f"Claude hooks/skills issues detected: {len(findings)}"
        if findings
        else "Claude hooks and skills passed parse checks."
    )
    return CheckBinding(tuple(findings), message=message, completed=not unchecked)


def claude_bindings(facts: dict[str, object], slots: Sequence[str]) -> tuple[CheckBinding, ...]:
    packages = cast(list[dict[str, Any]], facts["packages"])
    rows = [_package_bindings(package, slots) for package in packages]
    if not facts["shared"]:
        return rows[0]
    # Historical shared checks union complete finding identities in package
    # order, not merely rule IDs or paths (e.g. distinct marketplace entries).
    combined = []
    for checks in zip(*rows, strict=True):
        failures = sum(bool(check.findings) for check in checks)
        message = f"{failures} of {len(checks)} Claude plugin entries failed." if failures else checks[0].message
        combined.append(
            CheckBinding(
                tuple(dict.fromkeys(finding for check in checks for finding in check.findings)),
                message=message,
                applicable=any(check.applicable for check in checks),
                completed=all(check.completed for check in checks),
            )
        )
    return tuple(combined)
