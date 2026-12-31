"""OpenCode ecosystem checks over a canonical bounded category rubric."""

from ..ecosystems.types import NormalizedPackage
from ..models import CheckResult
from .category_native import NativeCategoryValidationError, run_native_category
from .category_observed_binding import require_observed_checks
from .opencode_observations import Observation, observe, observe_commands, observe_config, observe_mcp, observe_plugins
from .opencode_rubric import binding, materialize, wire


def check_opencode_config(package: NormalizedPackage) -> CheckResult:
    return materialize(observe_config(package))


def check_opencode_plugins(package: NormalizedPackage) -> CheckResult:
    return materialize(observe_plugins(package))


def check_opencode_commands(package: NormalizedPackage) -> CheckResult:
    return materialize(observe_commands(package))


def check_opencode_mcp_shape(package: NormalizedPackage) -> CheckResult:
    return materialize(observe_mcp(package))


def run_opencode_checks(package: NormalizedPackage) -> tuple[CheckResult, ...]:
    captured: list[tuple[Observation, ...]] = []

    def prepare() -> tuple[dict[str, object], tuple[str, ...]]:
        if captured:
            raise NativeCategoryValidationError("Repeated OpenCode category observation.")
        observations = observe(package)
        captured.append(observations)
        return wire(observations)

    def compatibility() -> tuple[CheckResult, ...]:
        return tuple(materialize(row) for row in (captured[0] if captured else observe(package)))

    def contracts():
        return tuple(binding(row)[0] for row in captured[0])

    result = run_native_category(
        "opencode",
        prepare,
        compatibility,
        contracts,
        allow_captured_fallback=True,
        require_dispatch_for_bounded_request=True,
    )
    if captured:
        require_observed_checks(result, tuple(binding(row)[1] for row in captured[0]))
    return result
