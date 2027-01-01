"""Kimi plugin manifest and declared-bundle checks."""

from __future__ import annotations

from pathlib import Path

from ..ecosystems.types import NormalizedPackage
from ..models import CheckResult
from .category_observed_binding import project_observed_category
from .code_quality import check_no_eval, check_no_shell_injection
from .kimi_observations import (
    Observation,
    observe_declared_paths,
    observe_manifest,
    observe_manifest_shapes,
    observe_mcp_servers,
)
from .kimi_rubric import binding, materialize, wire
from .security import (
    check_credential_access,
    check_license,
    check_no_approval_bypass_defaults,
    check_security_md,
)
from .security_archives import ArchiveCoverage
from .security_binaries import UninspectedBinary, uninspected_binary_check


def check_kimi_manifest(package: NormalizedPackage) -> CheckResult:
    return materialize(observe_manifest(package))


def check_kimi_declared_paths(package: NormalizedPackage) -> CheckResult:
    return materialize(observe_declared_paths(package))


def check_kimi_manifest_shapes(package: NormalizedPackage) -> CheckResult:
    return materialize(observe_manifest_shapes(package))


def check_kimi_mcp_servers(package: NormalizedPackage) -> CheckResult:
    return materialize(observe_mcp_servers(package))


def _category_checks(package: NormalizedPackage) -> tuple[CheckResult, ...]:
    def observe() -> tuple[Observation, ...]:
        return (
            observe_manifest(package),
            observe_declared_paths(package),
            observe_manifest_shapes(package),
            observe_mcp_servers(package),
        )

    return project_observed_category(
        "kimi", observe, wire=wire, materialize=materialize, binding=binding, observation_name="Kimi"
    )


def _bundle_files(package: NormalizedPackage) -> tuple[Path, ...]:
    relative_files = {
        relative
        for component, values in package.components.items()
        if component != "mcp_servers"
        for relative in values
    }
    if package.manifest_path is not None:
        relative_files.add(package.manifest_path.relative_to(package.root_path).as_posix())
    return tuple(sorted((package.root_path / relative for relative in relative_files), key=str))


def run_kimi_checks(package: NormalizedPackage) -> tuple[CheckResult, ...]:
    """Run Kimi schema, path, MCP, and declared-content checks."""

    files = _bundle_files(package)
    uninspected: list[UninspectedBinary] = []
    archives = ArchiveCoverage()
    credential_checks = check_credential_access(package.root_path, files, uninspected=uninspected, archives=archives)
    return (
        *_category_checks(package),
        check_security_md(package.root_path),
        check_license(package.root_path),
        *credential_checks,
        check_no_approval_bypass_defaults(package.root_path, files),
        check_no_eval(package.root_path, files),
        check_no_shell_injection(package.root_path, files),
        *((uninspected_binary_check(package.root_path.resolve(), uninspected),) if uninspected else ()),
        *archives.checks(),
    )
