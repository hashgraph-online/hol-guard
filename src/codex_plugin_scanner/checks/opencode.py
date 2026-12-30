"""OpenCode ecosystem checks."""

from __future__ import annotations

from pathlib import Path, PureWindowsPath

from ..ecosystems.opencode import OpenCodePackage
from ..ecosystems.types import NormalizedPackage
from ..models import CheckResult, Finding, Severity
from ..path_support import is_safe_relative_path
from .ecosystem_common import has_frontmatter


def _config_file(root: Path, path: Path | None) -> str:
    if path is None:
        return "opencode.json"
    return path.relative_to(root).as_posix() if path.is_relative_to(root) else path.name


def _config_path(package: NormalizedPackage) -> Path | None:
    if isinstance(package, OpenCodePackage) and package.config_path is not None:
        return package.config_path
    if package.manifest_path is not None and package.manifest_path.name != "package.json":
        return package.manifest_path
    return None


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
        category="opencode",
        title=title,
        description=description,
        remediation=remediation,
        file_path=file_path,
    )


def check_opencode_config(package: NormalizedPackage) -> CheckResult:
    config_path = _config_path(package)
    if config_path is None and package.manifest_path is None:
        return CheckResult(
            name="OpenCode config discovered",
            passed=True,
            points=2,
            max_points=2,
            message="OpenCode workspace detected via .opencode directory.",
        )
    if package.manifest_parse_error:
        errors = list(package.config_errors if isinstance(package, OpenCodePackage) else ())
        if isinstance(package, OpenCodePackage) and package.package_manifest_error is not None:
            errors.append(
                (
                    package.manifest_path or package.root_path / "package.json",
                    package.package_manifest_error,
                )
            )
        if not errors:
            errors = [(config_path or package.manifest_path, package.manifest_parse_error_reason or "invalid-json")]
        reason_messages = {
            "file-not-found": "was not found while scanning.",
            "permission-denied": "could not be read due to permissions.",
            "read-error": "could not be read.",
            "not-object": "must contain a top-level JSON object.",
            "invalid-json": "is not valid JSON/JSONC.",
        }
        findings = []
        for path, reason in errors:
            file = _config_file(package.root_path, path)
            is_package_manifest = path is not None and path.name == "package.json"
            findings.append(
                _finding(
                    "OPENCODE_PACKAGE_MANIFEST_INVALID" if is_package_manifest else "OPENCODE_CONFIG_INVALID",
                    "OpenCode package manifest is invalid" if is_package_manifest else "OpenCode config is invalid",
                    f"{file} {reason_messages.get(reason, 'could not be parsed.')}",
                    "Fix package.json syntax." if is_package_manifest else "Fix opencode.json/opencode.jsonc syntax.",
                    file_path=file,
                )
            )
        return CheckResult(
            name="OpenCode config discovered",
            passed=False,
            points=0,
            max_points=2,
            message=findings[0].description if len(findings) == 1 else f"{len(findings)} OpenCode config files failed.",
            findings=tuple(findings),
        )
    parsed_path = config_path or package.manifest_path
    return CheckResult(
        name="OpenCode config discovered",
        passed=True,
        points=2,
        max_points=2,
        message=f"{parsed_path.name if parsed_path is not None else 'opencode.json'} parsed successfully.",
    )


def _plugin_entries(configured: object) -> list[tuple[int | str, object]]:
    if isinstance(configured, list):
        return list(enumerate(configured))
    if isinstance(configured, dict):
        return list(configured.items())
    return []


def _plugin_reference(entry: object, *, legacy: bool) -> str | None:
    if legacy and isinstance(entry, list) and len(entry) == 2 and isinstance(entry[1], dict):
        entry = entry[0]
    elif not legacy and isinstance(entry, dict):
        entry = entry.get("package")
    return entry if isinstance(entry, str) else None


def _check_local_plugin(
    root: Path,
    source: Path | None,
    value: str,
    *,
    directory_required: bool,
) -> Finding | None:
    private_path = (
        value.startswith(("/", "\\")) or bool(PureWindowsPath(value).drive) or value.lower().startswith("file:")
    )
    if not private_path and not value.startswith("."):
        return None
    file = _config_file(root, source)
    if private_path or any(ord(char) < 32 for char in value):
        return _finding(
            "OPENCODE_PLUGIN_PATH_UNSAFE",
            "OpenCode plugin path is not a relative repository path",
            "The plugin reference uses an absolute path, file URL, or invalid path characters.",
            "Use only relative in-repository plugin paths.",
            file_path=file,
        )
    base = source.parent.relative_to(root) if source is not None and source.parent.is_relative_to(root) else Path()
    relative = base / value
    if not is_safe_relative_path(root, relative.as_posix()):
        return _finding(
            "OPENCODE_PLUGIN_PATH_UNSAFE",
            "OpenCode plugin path escapes the repository",
            f'The plugin reference "{value}" resolves outside the repository root.',
            "Use only relative in-repository plugin paths.",
            file_path=file,
        )
    target = root / relative
    if not target.exists():
        return _finding(
            "OPENCODE_PLUGIN_PATH_MISSING",
            "OpenCode plugin path is missing",
            f'The plugin reference "{value}" does not exist.',
            "Fix plugin path references in opencode config.",
            file_path=file,
        )
    if directory_required and not target.is_dir():
        return _finding(
            "OPENCODE_PLUGIN_PATH_NOT_DIRECTORY",
            "OpenCode plugin reference must point to a directory",
            f'The OpenCode V2 plugin reference "{value}" does not point to a directory.',
            "Point to the plugin directory containing its server or index file.",
            file_path=file,
        )
    return None


def check_opencode_plugins(package: NormalizedPackage) -> CheckResult:
    manifest = package.raw_manifest
    if all(manifest.get(field) is None for field in ("plugin", "plugins")):
        return CheckResult(
            name="OpenCode plugin references resolve",
            passed=True,
            points=0,
            max_points=0,
            message="No plugin references declared in OpenCode config.",
            applicable=False,
        )
    config_sources = package.plugin_sources if isinstance(package, OpenCodePackage) else {}
    findings = []
    for field in ("plugin", "plugins"):
        configured = manifest.get(field)
        sources = config_sources.get(field, {})
        legacy = field == "plugin"
        for key, entry in _plugin_entries(configured):
            value = _plugin_reference(entry, legacy=legacy)
            if value is None:
                continue
            finding = _check_local_plugin(
                package.root_path,
                sources.get(key, _config_path(package) or package.manifest_path),
                value,
                directory_required=not legacy and isinstance(configured, list),
            )
            if finding is not None:
                findings.append(finding)

    if not findings:
        return CheckResult(
            name="OpenCode plugin references resolve",
            passed=True,
            points=4,
            max_points=4,
            message="OpenCode plugin references resolve locally.",
        )
    return CheckResult(
        name="OpenCode plugin references resolve",
        passed=False,
        points=0,
        max_points=4,
        message=f"OpenCode plugin path issues: {len(findings)}",
        findings=tuple(findings),
    )


def check_opencode_commands(package: NormalizedPackage) -> CheckResult:
    root = package.root_path
    command_paths = package.components.get("commands", ())
    if not command_paths:
        return CheckResult(
            name="OpenCode command markdown structure",
            passed=True,
            points=0,
            max_points=0,
            message="No OpenCode command markdown files detected.",
            applicable=False,
        )

    issues: list[Finding] = []
    for relative_path in command_paths:
        path = root / relative_path
        try:
            content = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if not has_frontmatter(content):
            issues.append(
                _finding(
                    "OPENCODE_COMMAND_FRONTMATTER_INVALID",
                    "OpenCode command markdown is missing frontmatter",
                    f"{relative_path} should include frontmatter with name/description.",
                    "Add frontmatter at the top of the command markdown file.",
                    file_path=relative_path,
                    severity=Severity.LOW,
                )
            )

    if not issues:
        return CheckResult(
            name="OpenCode command markdown structure",
            passed=True,
            points=4,
            max_points=4,
            message="OpenCode command markdown files include frontmatter.",
        )
    return CheckResult(
        name="OpenCode command markdown structure",
        passed=False,
        points=0,
        max_points=4,
        message=f"OpenCode command markdown issues: {len(issues)}",
        findings=tuple(issues),
    )


def check_opencode_mcp_shape(package: NormalizedPackage) -> CheckResult:
    manifest = package.raw_manifest
    mcp = manifest.get("mcp")
    if mcp is None:
        return CheckResult(
            name="OpenCode MCP shape",
            passed=True,
            points=0,
            max_points=0,
            message="No OpenCode mcp configuration declared.",
            applicable=False,
        )
    if isinstance(mcp, dict):
        return CheckResult(
            name="OpenCode MCP shape",
            passed=True,
            points=3,
            max_points=3,
            message="OpenCode mcp configuration is object-shaped.",
        )
    source = package.mcp_source if isinstance(package, OpenCodePackage) else None
    return CheckResult(
        name="OpenCode MCP shape",
        passed=False,
        points=0,
        max_points=3,
        message="OpenCode mcp configuration must be an object.",
        findings=(
            _finding(
                "OPENCODE_MCP_INVALID",
                "OpenCode mcp configuration is invalid",
                "The mcp field in opencode config must be an object.",
                "Update mcp to an object in opencode.json/opencode.jsonc.",
                file_path=_config_file(package.root_path, source or _config_path(package) or package.manifest_path),
            ),
        ),
    )


def run_opencode_checks(package: NormalizedPackage) -> tuple[CheckResult, ...]:
    """Run OpenCode ecosystem checks."""

    return (
        check_opencode_config(package),
        check_opencode_plugins(package),
        check_opencode_commands(package),
        check_opencode_mcp_shape(package),
    )
