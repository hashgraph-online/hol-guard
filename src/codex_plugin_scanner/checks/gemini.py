"""Gemini ecosystem checks."""

from __future__ import annotations

import importlib
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING or sys.version_info >= (3, 11):
    import tomllib
else:
    tomllib = importlib.import_module("tomli")

from ..ecosystems.gemini import HOOKS_CONFIG
from ..ecosystems.types import NormalizedPackage
from ..models import CheckResult, Finding, Severity
from .category_native import CheckContract, NativeCategoryValidationError, run_native_category
from .category_observed_binding import require_observed_checks
from .ecosystem_common import SEMVER_RE
from .gemini_category_binding import gemini_bindings
from .gemini_category_facts import (
    GeminiObservation,
    command_observation,
    context_observation,
    mcp_urls,
    nonblank_text,
    prepare_gemini_observation,
)
from .security_mcp_transport import check_mcp_transport_facts, check_mcp_transport_urls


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
        category="gemini",
        title=title,
        description=description,
        remediation=remediation,
        file_path=file_path,
    )


def check_manifest_required_fields(
    package: NormalizedPackage, *, observation: GeminiObservation | None = None
) -> CheckResult:
    manifest = package.raw_manifest
    missing: list[str] = []
    name_present = (
        observation.name_present if observation is not None else nonblank_text(manifest.get("name")) is not None
    )
    version = observation.version if observation is not None else nonblank_text(manifest.get("version"))
    for field, present in (("name", name_present), ("version", version is not None)):
        if not present:
            missing.append(field)
    if version is not None and not SEMVER_RE.match(version):
        missing.append("version-semver")
    if not missing:
        return CheckResult(
            name="Gemini manifest required fields",
            passed=True,
            points=5,
            max_points=5,
            message="Gemini manifest has required fields.",
        )
    findings: list[Finding] = []
    for missing_field in missing:
        if missing_field == "version-semver":
            findings.append(
                _finding(
                    "GEMINI_VERSION_BAD_SEMVER",
                    "Gemini extension version is not semver",
                    f'Gemini extension version "{version}" should match X.Y.Z.',
                    "Update gemini-extension.json version to semver.",
                    file_path="gemini-extension.json",
                    severity=Severity.LOW,
                )
            )
            continue
        findings.append(
            _finding(
                f"GEMINI_FIELD_MISSING_{missing_field.upper()}",
                f'Gemini field "{missing_field}" missing',
                f'Gemini extension manifest requires a "{missing_field}" string.',
                f'Add "{missing_field}" to gemini-extension.json.',
                file_path="gemini-extension.json",
            )
        )
    return CheckResult(
        name="Gemini manifest required fields",
        passed=False,
        points=0,
        max_points=5,
        message=f"Gemini manifest issues: {', '.join(missing)}",
        findings=tuple(findings),
    )


def check_commands_toml(package: NormalizedPackage, *, observation: GeminiObservation | None = None) -> CheckResult:
    command_paths = observation.paths if observation is not None else package.components.get("commands", ())
    if not command_paths:
        return CheckResult(
            name="Gemini command TOML files parse",
            passed=True,
            points=0,
            max_points=0,
            message="No Gemini command TOML files detected.",
            applicable=False,
        )
    issues: list[Finding] = []
    valid = (
        observation.command_valid
        if observation is not None
        else command_observation(package, command_paths, tomllib.loads)
    )
    for relative_path, parsed in zip(command_paths, valid, strict=True):
        if not parsed:
            issues.append(
                _finding(
                    "GEMINI_COMMAND_TOML_INVALID",
                    "Gemini command TOML is invalid",
                    f"{relative_path} is not valid TOML.",
                    "Fix TOML syntax in the command file.",
                    file_path=relative_path,
                )
            )
    if not issues:
        return CheckResult(
            name="Gemini command TOML files parse",
            passed=True,
            points=5,
            max_points=5,
            message="Gemini command TOML files parse successfully.",
        )
    return CheckResult(
        name="Gemini command TOML files parse",
        passed=False,
        points=0,
        max_points=5,
        message=f"Invalid Gemini command TOML files: {', '.join(f.file_path or '' for f in issues[:3])}",
        findings=tuple(issues),
    )


def check_context_and_mcp(package: NormalizedPackage, *, observation: GeminiObservation | None = None) -> CheckResult:
    manifest = package.raw_manifest
    findings: list[Finding] = []
    context_file = (
        observation.context_path if observation is not None else nonblank_text(manifest.get("contextFileName"))
    )
    state = observation.context if observation is not None else context_observation(package, context_file)
    if context_file is not None:
        if state == "unsafe":
            findings.append(
                _finding(
                    "GEMINI_CONTEXT_FILE_UNSAFE",
                    "Gemini context file path is unsafe",
                    f'contextFileName must stay within the repository root; received "{context_file}".',
                    "Use a relative in-repository path for contextFileName.",
                    file_path="gemini-extension.json",
                )
            )
        elif state == "missing":
            findings.append(
                _finding(
                    "GEMINI_CONTEXT_FILE_MISSING",
                    "Gemini context file is missing",
                    f'contextFileName points to "{context_file}", but that file is missing.',
                    "Add the context file or remove contextFileName.",
                    file_path="gemini-extension.json",
                    severity=Severity.LOW,
                )
            )
    mcp_servers = manifest.get("mcpServers")
    mcp_invalid = (
        observation.mcp == "invalid"
        if observation is not None
        else mcp_servers is not None and not isinstance(mcp_servers, dict)
    )
    if mcp_invalid:
        findings.append(
            _finding(
                "GEMINI_MCP_SERVERS_INVALID",
                "Gemini mcpServers must be an object",
                "The mcpServers field should be a JSON object keyed by server name.",
                "Update mcpServers to an object in gemini-extension.json.",
                file_path="gemini-extension.json",
            )
        )
    exclude_tools = manifest.get("excludeTools")
    exclude_valid = (
        observation.exclude_tools_valid
        if observation is not None
        else (
            exclude_tools is None
            or (isinstance(exclude_tools, list) and all(isinstance(item, str) for item in exclude_tools))
        )
    )
    if not exclude_valid:
        findings.append(
            _finding(
                "GEMINI_EXCLUDE_TOOLS_INVALID",
                "Gemini excludeTools must be an array of strings",
                "excludeTools should list command names as string values.",
                "Fix excludeTools in gemini-extension.json.",
                file_path="gemini-extension.json",
                severity=Severity.LOW,
            )
        )
    if not findings:
        return CheckResult(
            name="Gemini context and MCP shape",
            passed=True,
            points=5,
            max_points=5,
            message="Gemini context and MCP fields are valid.",
        )
    return CheckResult(
        name="Gemini context and MCP shape",
        passed=False,
        points=0,
        max_points=5,
        message=f"Gemini manifest context/MCP issues: {len(findings)}",
        findings=tuple(findings),
    )


def _legacy_gemini_checks(
    package: NormalizedPackage, observation: GeminiObservation | None = None
) -> tuple[CheckResult, ...]:
    checks = (
        check_manifest_required_fields(package, observation=observation),
        check_commands_toml(package, observation=observation),
        check_context_and_mcp(package, observation=observation),
    )
    hooks_incomplete = (
        observation.hooks_incomplete if observation is not None else package.metadata.get("hooks_incomplete") == "true"
    )
    if hooks_incomplete:
        checks += (
            CheckResult(
                name="Gemini extension hook configuration",
                passed=False,
                points=0,
                max_points=0,
                completed=False,
                message="Gemini extension hook declarations could not be fully checked",
                findings=(
                    _finding(
                        "GEMINI_HOOKS_UNCHECKED",
                        "Gemini hook coverage is incomplete",
                        "The hook file is unreadable, malformed, or contains unsupported declarations.",
                        "Use the Gemini CLI hook schema in a readable file inside the extension.",
                        HOOKS_CONFIG,
                        Severity.INFO,
                    ),
                ),
            ),
        )
    if observation is not None:
        if observation.mcp == "object":
            return (*checks, check_mcp_transport_facts(observation.transport_hardened, "gemini-extension.json"))
        return checks
    servers = package.raw_manifest.get("mcpServers")
    if not isinstance(servers, dict):
        return checks
    return (*checks, check_mcp_transport_urls(mcp_urls(servers), "gemini-extension.json"))


def _contracts(observation: GeminiObservation) -> tuple[CheckContract, ...]:
    contracts = (
        CheckContract(
            "Gemini manifest required fields",
            5,
            {
                "GEMINI_FIELD_MISSING_NAME": "medium",
                "GEMINI_FIELD_MISSING_VERSION": "medium",
                "GEMINI_VERSION_BAD_SEMVER": "low",
            },
        ),
        CheckContract(
            "Gemini command TOML files parse",
            5,
            {"GEMINI_COMMAND_TOML_INVALID": "medium"},
            applicable=bool(observation.command_valid),
        ),
        CheckContract(
            "Gemini context and MCP shape",
            5,
            {
                "GEMINI_CONTEXT_FILE_UNSAFE": "medium",
                "GEMINI_CONTEXT_FILE_MISSING": "low",
                "GEMINI_MCP_SERVERS_INVALID": "medium",
                "GEMINI_EXCLUDE_TOOLS_INVALID": "low",
            },
        ),
    )
    if observation.hooks_incomplete:
        contracts += (
            CheckContract(
                "Gemini extension hook configuration", 0, {"GEMINI_HOOKS_UNCHECKED": "info"}, completed=False
            ),
        )
    if observation.mcp == "object":
        contracts += (
            CheckContract(
                "MCP remote transports are hardened",
                4,
                {"MCP_REMOTE_URL_INSECURE": "high"},
                finding_category="security",
                applicable=bool(observation.transport_hardened),
            ),
        )
    return contracts


def run_gemini_checks(package: NormalizedPackage) -> tuple[CheckResult, ...]:
    """Run the complete category once on the selected native scanner when supported."""
    observation: GeminiObservation | None = None
    prepared: list[tuple[dict[str, object], tuple[str, ...]]] = []
    used_legacy = False

    def prepare() -> tuple[dict[str, object], tuple[str, ...]] | None:
        nonlocal observation
        observation = prepare_gemini_observation(package, tomllib.loads)
        item = observation.request() if observation is not None else None
        if item is not None:
            prepared.append(item)
        return item

    def contracts() -> tuple[CheckContract, ...]:
        assert observation is not None
        return _contracts(observation)

    def compatibility() -> tuple[CheckResult, ...]:
        nonlocal used_legacy
        used_legacy = True
        return _legacy_gemini_checks(package, observation)

    result = run_native_category("gemini", prepare, compatibility, contracts, allow_captured_fallback=True)
    if not used_legacy:
        if len(prepared) != 1:
            raise NativeCategoryValidationError("Native category requires exactly one captured observation.")
        facts, slots = prepared[0]
        require_observed_checks(result, gemini_bindings(facts, slots))
    return result
