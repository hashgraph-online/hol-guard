"""Operational security checks over a canonical bounded category rubric."""

from collections.abc import Callable
from pathlib import Path

from ..models import CheckResult
from .category_observed_binding import project_observed_category
from .npm_dependency_scripts import check_npm_dependency_scripts
from .operational_security_observations import (
    DEPENDENCY_LOCKFILE_CHECK as DEPENDENCY_LOCKFILE_CHECK,
)
from .operational_security_observations import (
    NPM_INSTALL_SCRIPT_CHECK as NPM_INSTALL_SCRIPT_CHECK,
)
from .operational_security_observations import (
    Observation,
    observe_actions,
    observe_checkout,
    observe_dependabot,
    observe_lockfiles,
    observe_npm_install,
    observe_permissions,
)
from .operational_security_observations import observe as observe
from .operational_security_rubric import binding, materialize, wire
from .sbom_inventory import check_sbom_inventory


def check_actions_pinned(plugin_dir: Path) -> CheckResult:
    return materialize(observe_actions(plugin_dir))


def check_no_write_all_permissions(plugin_dir: Path) -> CheckResult:
    return materialize(observe_permissions(plugin_dir))


def check_no_privileged_untrusted_checkout(plugin_dir: Path) -> CheckResult:
    return materialize(observe_checkout(plugin_dir))


def check_dependabot_configured(plugin_dir: Path) -> CheckResult:
    return materialize(observe_dependabot(plugin_dir))


def check_dependency_lockfiles(plugin_dir: Path) -> CheckResult:
    return materialize(observe_lockfiles(plugin_dir))


def check_npm_install_scripts(plugin_dir: Path) -> CheckResult:
    return materialize(observe_npm_install(plugin_dir))


def project_operational_observations(read: Callable[[], tuple[Observation, ...]]) -> tuple[CheckResult, ...]:
    return project_observed_category("operational-security", read, wire=wire, materialize=materialize, binding=binding)


def supplemental_operational_checks(plugin_dir: Path) -> tuple[CheckResult, ...]:
    return (check_npm_dependency_scripts(plugin_dir), *check_sbom_inventory(plugin_dir))


def run_operational_security_checks(plugin_dir: Path) -> tuple[CheckResult, ...]:
    return (
        *project_operational_observations(lambda: observe(plugin_dir)),
        *supplemental_operational_checks(plugin_dir),
    )
