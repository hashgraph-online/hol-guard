"""Claude ecosystem checks."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

from ..ecosystems.types import NormalizedPackage
from ..models import CheckResult, Finding, Severity
from .claude_observations import ClaudeObservation, ComponentsObservation, observe_components


def _manifest_label(package: NormalizedPackage) -> str:
    if package.manifest_path is not None:
        # A local marketplace declaration can be outside its plugin directory.
        path = package.manifest_path
        return str(path.relative_to(package.root_path)) if path.is_relative_to(package.root_path) else str(path)
    if package.package_kind == "marketplace":
        return ".claude-plugin/marketplace.json"
    return ".claude-plugin/plugin.json"


def _finding(
    rule_id: str,
    title: str,
    description: str,
    remediation: str,
    file_path: str,
    severity: Severity = Severity.MEDIUM,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        category="claude",
        title=title,
        description=description,
        remediation=remediation,
        file_path=file_path,
    )


def check_manifest_exists(package: NormalizedPackage, *, exists: bool | None = None) -> CheckResult:
    if exists is None:
        exists = package.manifest_path is not None and package.manifest_path.exists()
    file_path = _manifest_label(package)
    return CheckResult(
        name="Claude manifest exists",
        passed=exists,
        points=4 if exists else 0,
        max_points=4,
        message="Claude manifest found" if exists else "Claude manifest missing",
        findings=()
        if exists
        else (
            _finding(
                "CLAUDE_MANIFEST_MISSING",
                "Claude manifest is missing",
                "The scanner could not find a plugin manifest or a local marketplace declaration.",
                "Add .claude-plugin/plugin.json or .claude-plugin/marketplace.json.",
                file_path=file_path,
            ),
        ),
    )


def check_required_fields(package: NormalizedPackage) -> CheckResult:
    manifest = package.raw_manifest
    name = manifest.get("name")
    missing: list[str] = []
    if not isinstance(name, str) or not name.strip():
        missing.append("name")
    if "version" in manifest and not isinstance(manifest["version"], str):
        return CheckResult(
            name="Claude manifest fields",
            passed=False,
            points=0,
            max_points=5,
            message="The optional Claude version must be a string.",
            findings=(
                _finding(
                    "CLAUDE_VERSION_INVALID_TYPE",
                    "Claude plugin version must be a string",
                    "Claude Code expects a string when a manifest sets a version.",
                    "Use a string version or omit the version field.",
                    file_path=_manifest_label(package),
                ),
            ),
        )
    if not missing:
        return CheckResult(
            name="Claude manifest fields",
            passed=True,
            points=5,
            max_points=5,
            message="Claude required fields are present.",
        )
    return CheckResult(
        name="Claude manifest fields",
        passed=False,
        points=0,
        max_points=5,
        message=f"Missing required Claude fields: {', '.join(missing)}",
        findings=tuple(
            _finding(
                f"CLAUDE_FIELD_MISSING_{field.upper()}",
                f'Claude field "{field}" is missing',
                f'The Claude manifest requires a non-empty "{field}" string.',
                f'Add "{field}" to the Claude manifest.',
                file_path=_manifest_label(package),
            )
            for field in missing
        ),
    )


def _marketplace_entry_findings(package: NormalizedPackage) -> tuple[Finding, ...]:
    path = package.marketplace_manifest_path
    if path is None or package.manifest_entry_index is None:
        return ()
    file_path = str(path.relative_to(package.root_path)) if path.is_relative_to(package.root_path) else str(path)
    entry = f"plugins[{package.manifest_entry_index}]"
    findings: list[Finding] = []
    if package.marketplace_conflicting_components:
        components = ", ".join(package.marketplace_conflicting_components)
        findings.append(
            _finding(
                "CLAUDE_MARKETPLACE_COMPONENTS_CONFLICT",
                "Claude marketplace entry conflicts with plugin.json",
                f"Claude Code cannot load {entry} with strict mode disabled "
                f"and these component fields present: {components}.",
                "Move the declarations to plugin.json or enable strict mode for the entry.",
                file_path=file_path,
            )
        )
    if package.marketplace_hooks_invalid:
        findings.append(
            _finding(
                "CLAUDE_MARKETPLACE_HOOKS_INVALID",
                "Claude marketplace hooks must use event arrays",
                f"Claude Code expects {entry}.hooks to be an inline object mapping events to matcher arrays.",
                "Declare hook matchers inline or move the hook file into the plugin manifest.",
                file_path=file_path,
            )
        )
    return tuple(findings)


def check_marketplace_structure(package: NormalizedPackage) -> CheckResult:
    if package.package_kind != "marketplace":
        entry_findings = _marketplace_entry_findings(package)
        return CheckResult(
            name="Claude marketplace structure",
            passed=not entry_findings,
            points=0,
            max_points=0,
            message="The Claude marketplace entry has conflicting or unsupported fields."
            if entry_findings
            else "Not a Claude marketplace package.",
            findings=entry_findings,
            applicable=bool(entry_findings),
        )
    plugins = package.raw_manifest.get("plugins")
    findings: list[Finding] = []
    if "strict" in package.raw_manifest:
        findings.append(
            _finding(
                "CLAUDE_MARKETPLACE_STRICT_INVALID",
                "Claude marketplace strict mode is not a root field",
                'Claude Code defines "strict" on each plugins[] entry, not at the marketplace root.',
                'Remove root-level "strict". Set boolean "strict" on a plugin entry, or omit it to default to true.',
                file_path=".claude-plugin/marketplace.json",
            )
        )
    if not isinstance(plugins, list):
        findings.insert(
            0,
            _finding(
                "CLAUDE_MARKETPLACE_PLUGINS_MISSING",
                "Claude marketplace plugins array missing",
                'The Claude marketplace manifest must include a top-level "plugins" array.',
                'Add "plugins": [] to .claude-plugin/marketplace.json.',
                file_path=".claude-plugin/marketplace.json",
            ),
        )
        return CheckResult(
            name="Claude marketplace structure",
            passed=False,
            points=0,
            max_points=4,
            message='Claude marketplace must include a "plugins" array.',
            findings=tuple(findings),
        )
    for index, plugin in enumerate(plugins):
        if not isinstance(plugin, dict) or "strict" not in plugin:
            continue
        if isinstance(plugin.get("strict"), bool):
            continue
        findings.append(
            _finding(
                "CLAUDE_MARKETPLACE_STRICT_INVALID",
                "Claude marketplace plugin strict mode is invalid",
                f'plugins[{index}] "strict" must be a boolean when present.',
                'Set "strict": true or false on the plugin entry, or omit it to default to true.',
                file_path=".claude-plugin/marketplace.json",
            )
        )
    if findings:
        return CheckResult(
            name="Claude marketplace structure",
            passed=False,
            points=0,
            max_points=4,
            message='Claude marketplace "strict" must be a per-plugin boolean when present.',
            findings=tuple(findings),
        )
    return CheckResult(
        name="Claude marketplace structure",
        passed=True,
        points=4,
        max_points=4,
        message="Claude marketplace shape is valid.",
    )


def check_relative_paths(package: NormalizedPackage) -> CheckResult:
    manifest = package.raw_manifest
    invalid_paths: list[str] = []
    path_fields = ("path", "pluginPath", "directory")

    def walk(value: object) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key in path_fields and isinstance(item, str) and item and not item.startswith("./"):
                    invalid_paths.append(key)
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(manifest)

    if not invalid_paths:
        return CheckResult(
            name="Claude custom paths are relative",
            passed=True,
            points=4,
            max_points=4,
            message="Claude custom paths use ./ relative form.",
        )

    return CheckResult(
        name="Claude custom paths are relative",
        passed=False,
        points=0,
        max_points=4,
        message=f"Non-relative Claude paths found: {', '.join(invalid_paths[:3])}",
        findings=tuple(
            _finding(
                "CLAUDE_PATH_NOT_RELATIVE",
                "Claude path is not relative",
                f'The value of "{entry}" does not start with "./".',
                'Use "./" relative paths for Claude plugin components.',
                file_path=_manifest_label(package),
                severity=Severity.LOW,
            )
            for entry in invalid_paths
        ),
    )


def check_hooks_and_skills(package: NormalizedPackage, *, observed: ComponentsObservation | None = None) -> CheckResult:
    facts = observed if observed is not None else observe_components(package)
    issues: list[Finding] = []
    unchecked = facts.default_unchecked
    if unchecked:
        issues.append(
            _finding(
                "CLAUDE_HOOKS_UNCHECKED",
                "Claude hooks were not checked",
                "The scanner could not safely inspect the plugin's default hook configuration.",
                "Use a regular hooks/hooks.json file inside the plugin directory.",
                file_path="hooks/hooks.json",
                severity=Severity.INFO,
            )
        )
    for hook in facts.hooks:
        if hook.shape == "unreadable":
            unchecked = True
            issues.append(
                _finding(
                    "CLAUDE_HOOKS_UNCHECKED",
                    "Claude hooks were not checked",
                    "The scanner could not read the hook configuration as a bounded UTF-8 file.",
                    "Use a small, regular UTF-8 JSON file inside the plugin directory.",
                    file_path=hook.location,
                    severity=Severity.INFO,
                )
            )
        elif hook.invalid:
            issues.append(
                _finding(
                    "CLAUDE_HOOKS_INVALID",
                    "Claude hooks file has an invalid structure",
                    "Hook files need a top-level hooks object mapping events to matcher arrays.",
                    "Put the event map inside the hooks property and use an array for each event.",
                    file_path=hook.location,
                )
            )

    for skill in facts.skills:
        if not skill.read:
            unchecked = True
            issues.append(
                _finding(
                    "CLAUDE_SKILL_UNCHECKED",
                    "Claude SKILL.md was not checked",
                    "The scanner could not read the skill as a bounded UTF-8 file.",
                    "Use a small, regular UTF-8 SKILL.md file inside the plugin directory.",
                    file_path=skill.location,
                    severity=Severity.INFO,
                )
            )
        elif skill.invalid:
            issues.append(
                _finding(
                    "CLAUDE_SKILL_FRONTMATTER_INVALID",
                    "Claude SKILL.md frontmatter is invalid",
                    f"{skill.location} is missing name/description frontmatter.",
                    "Add YAML frontmatter with at least name and description.",
                    file_path=skill.location,
                    severity=Severity.LOW,
                )
            )

    if not issues:
        return CheckResult(
            name="Claude hooks and skills are parseable",
            passed=True,
            points=5,
            max_points=5,
            message="Claude hooks and skills passed parse checks.",
        )
    return CheckResult(
        name="Claude hooks and skills are parseable",
        passed=False,
        points=0,
        max_points=5,
        message=f"Claude hooks/skills issues detected: {len(issues)}",
        findings=tuple(issues),
        completed=not unchecked,
    )


def _legacy_run_claude_checks(
    package: NormalizedPackage,
    *,
    include_components: bool = True,
    observed: ClaudeObservation | None = None,
) -> tuple[CheckResult, ...]:
    """Run Claude ecosystem checks."""

    marketplace_check = check_marketplace_structure(package)
    manifest_checks: tuple[CheckResult, ...] = (
        check_manifest_exists(package, exists=observed.exists if observed is not None else None),
        check_required_fields(package),
        marketplace_check,
        check_relative_paths(package),
    )
    if package.manifest_entry_index is not None and package.manifest_path == package.marketplace_manifest_path:
        entry = f"plugins[{package.manifest_entry_index}]"
        manifest_checks = tuple(
            replace(
                check,
                findings=tuple(
                    replace(finding, description=f"{finding.description} Check {entry} in the marketplace manifest.")
                    for finding in check.findings
                ),
            )
            if check is not marketplace_check
            else check
            for check in manifest_checks
        )
    if include_components and package.package_kind != "marketplace":
        if observed is not None:
            assert observed.components is not None
        return (
            *manifest_checks,
            check_hooks_and_skills(package, observed=observed.components if observed is not None else None),
        )
    return manifest_checks


def _legacy_run_shared_claude_checks(
    packages: list[NormalizedPackage],
    *,
    observed: Sequence[ClaudeObservation] | None = None,
) -> tuple[CheckResult, ...]:
    """Check every entry sharing a package directory and award each check's points once."""

    results: list[CheckResult] = []
    rows: Sequence[ClaudeObservation | None] = observed if observed is not None else [None] * len(packages)
    for checks in zip(
        *(_legacy_run_claude_checks(package, observed=facts) for package, facts in zip(packages, rows, strict=True)),
        strict=True,
    ):
        failures = sum(not check.passed for check in checks)
        worst = min(checks, key=lambda check: (check.points, check.passed, not check.applicable))
        results.append(
            replace(
                worst,
                passed=failures == 0,
                completed=all(check.completed for check in checks),
                message=f"{failures} of {len(checks)} Claude plugin entries failed." if failures else worst.message,
                findings=tuple(dict.fromkeys(finding for check in checks for finding in check.findings)),
            )
        )
    return tuple(results)


def run_claude_checks(package: NormalizedPackage, *, include_components: bool = True) -> tuple[CheckResult, ...]:
    """Evaluate the complete category on the selected runtime, with prior compatibility."""
    from .claude_native import native_claude_checks

    return native_claude_checks(
        [package],
        include_components=include_components,
        shared=False,
        legacy=lambda observed: _legacy_run_claude_checks(
            package, include_components=include_components, observed=observed[0] if observed is not None else None
        ),
    )


def run_shared_claude_checks(packages: list[NormalizedPackage]) -> tuple[CheckResult, ...]:
    """Evaluate and aggregate every entry in one selected category request."""
    from .claude_native import native_claude_checks

    return native_claude_checks(
        packages,
        include_components=True,
        shared=True,
        legacy=lambda observed: _legacy_run_shared_claude_checks(packages, observed=observed),
    )
