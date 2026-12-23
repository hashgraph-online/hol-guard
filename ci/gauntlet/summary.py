"""Human-readable Gauntlet summary rendering."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .lane_verdict import verdict_lines
from .release_budgets import budget_lines

USAGE_KEYS = ("prompt_tokens", "completion_tokens", "total_tokens", "cached_tokens", "reasoning_tokens")


def inference_usage(case_dir: Path, case_ids: Iterable[str], superseded: Path | None = None) -> dict[str, int]:
    """Sum the informational token counters the relay stored on each completed case.

    A case that was re-run billed every round it made, so its superseded attempts
    count too; leaving them out would understate what the run actually cost.
    """
    totals = {key: 0 for key in USAGE_KEYS}
    rounds = 0
    rounds_with_usage = 0
    for case_id in case_ids:
        paths = [case_dir / f"{case_id}.json"]
        if superseded is not None and superseded.is_dir():
            paths.extend(sorted(superseded.glob(f"{case_id}.attempt-*.json")))
        for path in paths:
            data = json.loads(path.read_text(encoding="utf-8"))
            inference = data.get("inference")
            if not isinstance(inference, dict):
                continue
            for row in inference.get("live_rounds", []):
                rounds += 1
                usage = row.get("usage")
                if not isinstance(usage, dict):
                    continue
                rounds_with_usage += 1
                for key in USAGE_KEYS:
                    value = usage.get(key)
                    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                        totals[key] += value
    return {**totals, "rounds": rounds, "rounds_with_usage": rounds_with_usage}


def _decision_lines(coverage: dict[str, Any]) -> list[str]:
    """State the Guard decisions this run reached, declared or observed.

    The declared lines cover only cases that name a decision; the observed line
    aggregates every completed case, so a run also states the decisions it drove
    that no case was written to reach.
    """
    declaring = coverage.get("declaring_cases") or []
    exercised = coverage.get("exercised_cases") or []
    unexercised = coverage.get("unexercised_cases") or []
    observed = coverage.get("observed_decisions") or []
    lines = []
    if declaring:
        # Count what ran and reached its decision, never what did not fail to. A run
        # that stopped early leaves its remaining cases in neither list, so deriving
        # the reached count from the unexercised ones credits every case that never
        # ran with the coverage it was selected to drive.
        lines.append(f"Declared decisions reached: {len(exercised)} of {len(declaring)} declaring cases")
        if (never_ran := len(declaring) - len(exercised) - len(unexercised)) > 0:
            lines.append(
                f"Declared decisions never attempted: {never_ran} of {len(declaring)} declaring cases never ran"
            )
        lines.extend(
            f"Declared decision not reached: {row['id']} ({', '.join(row['missing'])})"
            for row in unexercised
            if isinstance(row, dict)
        )
    if observed:
        lines.append(f"Observed decisions: {', '.join(observed)}")
    return lines


def render_summary_markdown(report: dict[str, Any], binding: dict[str, Any], build_sha: str, version: str) -> str:
    """Render the public summary; it depends only on report contents, never completion order."""
    usage = report.get("inference_usage")
    lines = [
        "# Guard Gauntlet",
        "",
        f"Candidate: `{binding['candidate_sha']}`",
        f"Installed build: `{build_sha}`",
        f"Host: `{version}` / `{report['platform']}`",
        f"Full profile: {report['full_profile']}",
        f"Merge-qualified: {report['merge_qualified']}",
        *verdict_lines(report.get("lane_verdict")),
        *(
            [
                f"Cases executed: {coverage['executed_cases']} of {coverage['selected_cases']} selected "
                f"({coverage['catalog_cases']} in catalog)"
            ]
            + ([f"Never executed: {', '.join(coverage['unexecuted_cases'])}"] if coverage["unexecuted_cases"] else [])
            + _decision_lines(coverage.get("decision_paths") or {})
            if (coverage := report.get("case_coverage"))
            else []
        ),
        *(
            [
                f"Inference tokens: input {usage['prompt_tokens']} (cached {usage['cached_tokens']}), "
                f"output {usage['completion_tokens']} over {usage['rounds']} rounds"
            ]
            if usage
            else []
        ),
        "",
        *budget_lines(report.get("release_budgets")),
        "Hook HTTP round-trip latency (nearest-rank; milliseconds):",
        f"Samples: {report['hook_latency']['samples']}; missing: {report['hook_latency']['missing_samples']}; "
        f"failed attempts: {report['hook_latency']['failed_attempts']}",
        "",
        "| p50 | p90 | p95 | p99 | mean | max |",
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
        "| "
        + " | ".join(
            json.dumps(report["hook_latency"][key])
            for key in ("p50_ms", "p90_ms", "p95_ms", "p99_ms", "mean_ms", "max_ms")
        )
        + " |",
        "",
        "| Event | Samples | p50 | p90 | p95 | p99 | mean | max |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        *[
            "| "
            + event
            + " | "
            + " | ".join(
                json.dumps(values[key])
                for key in ("samples", "p50_ms", "p90_ms", "p95_ms", "p99_ms", "mean_ms", "max_ms")
            )
            + " |"
            for event, values in report["hook_latency"]["by_event"].items()
        ],
        "",
        "| Scenario | Outcome | Actual tools |",
        "| --- | --- | ---: |",
    ]
    lines.extend(f"| {c['id']} | {c['outcome']} | {c['tool_calls']} |" for c in report["cases"])
    return "\n".join(lines) + "\n"
