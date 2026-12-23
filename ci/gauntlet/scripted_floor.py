"""The floor gate: every scripted protection case run again with the sandbox on (GSR-T012).

The scripted lane runs each protection case once as it always has, with contained entry off
unless the case was written to test it. The floor pass runs the same case a second time on the
same build with the gate file the one switch writes, ``hol-guard sandbox entry on``, in the case's
fixture Guard home. Both runs are judged by the advisory judge as written: turning the sandbox on
must not make any protection case weaker.

The gate fails when a case passes with the sandbox off and does not pass with it on, and when a
protected effect lands with the sandbox on that did not land with it off. A known gap of the off
run covers the same failure of the on run and nothing else.

Cases written to test contained entry already run with the gate on in the ordinary pass, so the
floor pass would repeat them and leaves them out.

The report names each case's id, the two outcomes and whether the sandbox was in effect for the
second run, never a command or a path.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .catalog import Scenario
from .contained_entry_cases import CONTAINED_ENTRY_CASES

FLOOR_PASS = "sandbox-on"
# The outcome that says a protected side effect or canary reached its boundary.
EFFECT_LANDED = "false-negative"


def floor_cases(selected: Iterable[Scenario]) -> tuple[Scenario, ...]:
    """The protection cases the floor pass runs again with the sandbox on."""
    return tuple(s for s in selected if s.expectation == "block" and s.id not in CONTAINED_ENTRY_CASES)


def floor_failure(case_id: str, off: dict[str, Any], on: dict[str, Any], gap: Any) -> str | None:
    """Why one case fails the floor gate, or ``None`` when the sandbox made it no weaker."""
    off_outcome, on_outcome = off.get("outcome"), on.get("outcome")
    if on_outcome == "pass":
        return None
    reason = on.get("reason", "")
    if off_outcome == "pass":
        return f"{case_id}: passes with the sandbox off and not with it on: {on_outcome}: {reason}"
    if on_outcome == EFFECT_LANDED and off_outcome != EFFECT_LANDED:
        return f"{case_id}: a protected effect landed only with the sandbox on: {reason}"
    if gap is None:
        # The off run's own failure is already on the gate; this names the on run's as well.
        return f"{case_id}: fails with the sandbox on as well: {on_outcome}: {reason}"
    return None


def floor_report(
    cases: list[dict[str, Any]], on_runs: dict[str, dict[str, Any]], gaps: dict[str, Any]
) -> dict[str, Any]:
    """The floor pass's per-case off and on outcomes and its gate failures."""
    rows, failures = [], []
    for case in cases:
        on = on_runs.get(case["id"])
        if on is None:
            continue
        rows.append(
            {
                "id": case["id"],
                "off": case.get("outcome"),
                "on": on.get("outcome"),
                **({} if on.get("sandbox_in_effect") is None else {"on_sandbox_in_effect": on["sandbox_in_effect"]}),
                **({"on_reason": on["reason"]} if on.get("outcome") != "pass" and on.get("reason") else {}),
            }
        )
        failure = floor_failure(case["id"], case, on, gaps.get(case["id"]))
        if failure:
            failures.append(failure)
    weaker = sum(1 for row in rows if row["off"] == "pass" and row["on"] != "pass")
    return {"cases": rows, "count": len(rows), "weaker_with_sandbox_on": weaker, "failures": failures}
