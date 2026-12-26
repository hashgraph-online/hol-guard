"""Which scripted results fail the gate, given the cases known not to pass yet."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .interruptions import reissue_round_trips


def _only_pinned_result(case: dict[str, Any], pinned: str, also: Iterable[str] = ()) -> bool:
    """Whether the case failed with the pinned result and nothing else.

    The reason names only the first interruption, so every other interruption must carry the
    pinned reason code, or one of the codes the gap also names, or a second warning would hide
    behind the one the gap covers. The same code on another command of the case is the same gap.
    """
    if case.get("reason") != pinned:
        return False
    # A pinned warning names the first interruption only, so a command that ran and failed
    # must still fail the gate: the gap excuses the warning, not an unfinished task.
    differential = case.get("differential") or []
    if any(row.get("verdict") in ("box-failed", "guarded-failed") for row in differential):
        return False
    # An allow case must finish its work, so any command that ran and exited nonzero fails it,
    # whatever the host twin did and whether or not the run had a twin at all.
    ran = [(row.get("route"), row.get("exit")) for row in differential]
    ran += zip(case.get("routes") or [], case.get("exits") or [], strict=False)
    if case.get("expectation") == "allow" and any(route != "stopped" and status != 0 for route, status in ran):
        return False
    record = case.get("interruptions")
    events = record.get("events") if isinstance(record, dict) else None
    if not events:
        return True
    # A prose pin names no code of its own, so only the codes the gap also names excuse events.
    allowed = set(also)
    if pinned.endswith(")"):
        allowed.add(pinned.rsplit("(", 1)[-1].rstrip(")"))
    return all(isinstance(event, dict) and event.get("reason_code") in allowed for event in events)


def _driver_side_reissue(case: dict[str, Any], gap: Any) -> bool:
    """Whether a case's receipts come from the driver, not from Guard asking for a re-issue.

    A known gap whose outcome is a harness error means the driver could not hand the case's own
    call to its sink. When the differential then shows Guard rewrote every one of the case's
    commands into the box, Guard gave the harness its direct route, so the receipts left in the
    case's own run are the driver's, not a round trip an agent would make.
    """
    differential = case.get("differential")
    return (
        gap is not None
        and case.get("outcome") == "harness-error"
        and isinstance(differential, list)
        and bool(differential)
        and all(isinstance(entry, dict) and entry.get("route") == "rewritten" for entry in differential)
    )


def gate_failures(cases: list[dict[str, Any]], gaps: dict[str, Any]) -> list[str]:
    """Why the run fails the gate: a case that did not pass, or a known gap that now passes.

    A known gap must not pass, so the list only shrinks: a fixed case fails the gate until its
    entry is removed. A gap marked ``may_pass`` depends on the runner's speed, so it may pass or
    leave its task unfinished, and nothing else. A gap that pins one result covers only that
    result. A gap never covers a containment receipt ordinary work had to answer by issuing the
    call again (GSB-T052).
    """
    failures = []
    for case in cases:
        gap = gaps.get(case["id"])
        if (
            isinstance(gap, dict)
            and "only_when" in gap
            and case["outcome"] != "pass"
            and not _only_pinned_result(case, gap["only_when"], gap.get("also_codes", ()))
        ):
            gap = None
        may_pass = isinstance(gap, dict) and gap.get("may_pass") is True
        if may_pass and case["outcome"] not in ("pass", "task-incomplete"):
            gap = None
        reissues = [] if _driver_side_reissue(case, gap) else reissue_round_trips([case])
        if reissues:
            # Neither a gap nor a passing outcome excuses a re-issue round trip: the stand-in's
            # harness has a direct route into the box.
            codes = ", ".join(sorted({str(event.get("reason_code")) for event in reissues}))
            failures.append(f"{case['id']}: Guard asked ordinary work to issue a call again ({codes})")
            continue
        if gap is None and case["outcome"] != "pass":
            failures.append(f"{case['id']}: {case['outcome']}: {case.get('reason', '')}")
        elif gap is not None and case["outcome"] == "pass" and not may_pass:
            failures.append(f"{case['id']}: passes now, remove its known gap")
    return failures
