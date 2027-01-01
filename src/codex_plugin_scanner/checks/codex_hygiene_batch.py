"""Bound the two adjacent Codex hygiene projections to one native request."""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

from ..models import CheckResult
from . import best_practices, operational_security
from .best_practice_observations import Observation as BestObservation
from .best_practice_rubric import binding as best_binding
from .best_practice_rubric import wire as best_wire
from .category_native import CheckContract, NativeCategoryValidationError, run_native_category
from .category_observed_binding import CheckBinding, require_observed_checks
from .operational_security_observations import Observation as OperationalObservation
from .operational_security_rubric import binding as operational_binding
from .operational_security_rubric import wire as operational_wire


@dataclass
class _BatchState:
    operational: tuple[OperationalObservation, ...] | None = None
    best: tuple[BestObservation, ...] | None = None
    supplemental: tuple[CheckResult, ...] = ()
    observation_error: Exception | None = None
    expected: tuple[tuple[CheckContract, CheckBinding], ...] = ()


def run_codex_hygiene_checks(plugin_dir: Path) -> tuple[tuple[CheckResult, ...], tuple[CheckResult, ...]]:
    """Return operational and best-practice results in their historical order.

    Only a selected batch-capable runtime prepares both finite observations.
    A previous runtime still uses the individual routes. A bound refusal
    reuses the captured observations; an uncertain native result never retries.
    """
    state = _BatchState()

    def prepare() -> tuple[dict[str, object], tuple[str, ...]] | None:
        if state.operational is not None:
            raise NativeCategoryValidationError("Repeated Codex hygiene observations.")
        state.operational = operational_security.observe(plugin_dir)
        operational_facts, operational_labels = operational_wire(state.operational)
        try:
            state.supplemental = operational_security.supplemental_operational_checks(plugin_dir)
            state.best = best_practices.observe(plugin_dir)
            best_facts, best_labels = best_wire(state.best)
        except Exception as error:
            # Evaluate the earlier native category before surfacing a later
            # local observation error, just as the sequential route does.
            state.observation_error = error
            return None
        state.expected = tuple(
            (replace(contract, finding_category=category), binding)
            for category, rows in (
                ("operational-security", tuple(map(operational_binding, state.operational))),
                ("best-practices", tuple(map(best_binding, state.best))),
            )
            for contract, binding in rows
        )
        return {
            "operational": operational_facts,
            "operational_slots": len(operational_labels),
            "best": best_facts,
            "best_slots": len(best_labels),
        }, (*operational_labels, *best_labels)

    def legacy() -> tuple[CheckResult, ...]:
        if state.operational is None:
            op = operational_security.run_operational_security_checks(plugin_dir)
            other = best_practices.run_best_practice_checks(plugin_dir)
            fallback.append((op, other))
            return ()
        prior = state.operational
        op = operational_security.project_operational_observations(lambda: prior)
        if state.observation_error is not None:
            raise state.observation_error
        if state.best is None:
            raise NativeCategoryValidationError("Missing captured Codex hygiene observations.")
        captured_best = state.best
        other = best_practices.project_best_observations(lambda: captured_best)
        fallback.append(((*op, *state.supplemental), other))
        return ()

    fallback: list[tuple[tuple[CheckResult, ...], tuple[CheckResult, ...]]] = []
    results = run_native_category(
        "codex-hygiene",
        prepare,
        legacy,
        lambda: tuple(contract for contract, _ in state.expected),
        allow_captured_fallback=True,
        require_dispatch_for_bounded_request=True,
    )
    if fallback:
        return fallback[0]
    if state.operational is None:
        raise NativeCategoryValidationError("Missing captured Codex hygiene observations.")
    require_observed_checks(results, tuple(binding for _, binding in state.expected))
    split = len(state.operational)
    return (*results[:split], *state.supplemental), results[split:]
