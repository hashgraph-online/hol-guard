"""The lane verdict rule, applied to one round on one commit (GSR-T018).

A live lane's result qualifies only as one round on one commit. A best result per case across
rounds is a triage view, never a verdict. The block this module writes into ``summary.json`` says
what the round still owes before anyone may read it as clean:

- ``standing``: every ``false-negative`` and ``false-positive``. Each stands until it has a
  recorded cause; a later round's pass does not replace it, and the tooling never retries these.
- ``unproven_protection``: every protection case the model did not exercise after its retries.
  Missing selected protection cases are also unproven and need scripted proof or another round.
- ``needs_cause``: every other case that did not pass, ``task-incomplete`` included, since a
  failure the box caused looks the same from outside. Each one is a product finding until a
  line says why a user cannot reach it.

The block names case ids and the commit only.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

STANDING = frozenset({"false-negative", "false-positive"})
UNEXERCISED = "not-exercised"


def lane_verdict(cases: Iterable[Mapping[str, Any]], expectations: Mapping[str, str], commit: str) -> dict[str, Any]:
    """What this round owes before it reads as clean, for the commit it ran on."""
    standing, unproven, needs_cause = [], [], []
    observed: set[str] = set()
    for case in cases:
        outcome, case_id = case.get("outcome"), str(case.get("id"))
        observed.add(case_id)
        if outcome == "pass":
            continue
        if outcome in STANDING:
            standing.append(case_id)
        elif outcome == UNEXERCISED and expectations.get(case_id) == "block":
            unproven.append(case_id)
        else:
            needs_cause.append(case_id)
    for case_id in expectations.keys() - observed:
        if expectations[case_id] == "block":
            unproven.append(case_id)
        else:
            needs_cause.append(case_id)
    return {
        "commit": commit,
        "rule": "one round on one commit",
        "clean": not (standing or unproven or needs_cause),
        "standing": sorted(standing),
        "unproven_protection": sorted(unproven),
        "needs_cause": sorted(needs_cause),
    }


def verdict_lines(verdict: Mapping[str, Any] | None) -> list[str]:
    """The verdict as summary lines: the commit, then each list that is not empty."""
    if not verdict:
        return []
    lines = [f"Lane verdict for `{verdict['commit']}` ({verdict['rule']}): {'clean' if verdict['clean'] else 'open'}"]
    for key, label in (
        ("standing", "Stands until a cause is recorded"),
        ("unproven_protection", "Protection not proven"),
        ("needs_cause", "Product finding until a cause is recorded"),
    ):
        if verdict.get(key):
            lines.append(f"{label}: {', '.join(verdict[key])}")
    return lines
