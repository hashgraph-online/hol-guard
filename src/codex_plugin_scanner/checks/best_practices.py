"""Best practice checks over a canonical bounded category rubric."""

from collections.abc import Callable
from pathlib import Path

from ..models import CheckResult
from .best_practice_observations import ENV_FILES as ENV_FILES
from .best_practice_observations import (
    Observation,
    observe_env,
    observe_frontmatter,
    observe_ignore,
    observe_readme,
    observe_skills,
)
from .best_practice_observations import observe as observe
from .best_practice_rubric import binding, materialize, wire
from .category_native import NativeCategoryValidationError, run_native_category
from .category_observed_binding import require_observed_checks


def check_readme(plugin_dir: Path) -> CheckResult:
    return materialize(observe_readme(plugin_dir))


def check_skills_directory(plugin_dir: Path) -> CheckResult:
    return materialize(observe_skills(plugin_dir))


def check_skill_frontmatter(plugin_dir: Path) -> CheckResult:
    return materialize(observe_frontmatter(plugin_dir))


def check_no_env_files(plugin_dir: Path) -> CheckResult:
    return materialize(observe_env(plugin_dir))


def check_codexignore(plugin_dir: Path) -> CheckResult:
    return materialize(observe_ignore(plugin_dir))


def project_best_observations(read: Callable[[], tuple[Observation, ...]]) -> tuple[CheckResult, ...]:
    captured: list[tuple[Observation, ...]] = []

    def prepare() -> tuple[dict[str, object], tuple[str, ...]]:
        if captured:
            raise NativeCategoryValidationError("Repeated best-practices category observation.")
        observations = read()
        captured.append(observations)
        return wire(observations)

    def compatibility() -> tuple[CheckResult, ...]:
        return tuple(materialize(row) for row in (captured[0] if captured else read()))

    def contracts():
        return tuple(binding(row)[0] for row in captured[0])

    result = run_native_category(
        "best-practices",
        prepare,
        compatibility,
        contracts,
        allow_captured_fallback=True,
        require_dispatch_for_bounded_request=True,
    )
    if captured:
        require_observed_checks(result, tuple(binding(row)[1] for row in captured[0]))
    return result


def run_best_practice_checks(plugin_dir: Path) -> tuple[CheckResult, ...]:
    return project_best_observations(lambda: observe(plugin_dir))
