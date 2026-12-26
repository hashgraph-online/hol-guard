"""Added box-entry overhead across the scripted shards, with a regression gate (GSR-T021, T026, T027).

Each scripted shard reports, per contained command, how long the run took in the box and how long
its host twin took. This module merges every shard of one platform, differences the two per command,
and reports p50 and p95 against the recorded baseline in ``box_overhead_baseline.json``.

The gate fails when the merged p95 (or p50) is more than the baseline times a ratio and more than the
baseline plus a fixed slack. The slack keeps a shared runner's noise from failing a build. It does not
move the 30 ms target: the report states the gap to the target and the stage that costs most, and a
platform whose measured floor stays above 30 ms is written down in the baseline with its cause. No
protected-name search or check is shortened to reach the number (PRD 7.3).

The report holds counts and durations only, never a command, a path or an output.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .percentiles import percentile
from .stage_times import rank_stages

BASELINE = Path(__file__).resolve().with_name("box_overhead_baseline.json")
BASELINE_SCHEMA = "hol.guard-box-overhead-baseline.v1"
REPORT_SCHEMA = "hol.guard-box-overhead-report.v1"
TARGET_P95_MS = 30
PLATFORMS = ("linux", "darwin")
MIN_COMMANDS = 20


def load_baseline(path: Path = BASELINE) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != BASELINE_SCHEMA or data.get("target_p95_ms") != TARGET_P95_MS:
        raise ValueError("box overhead baseline has the wrong schema or moves the 30 ms target")
    margin = data.get("margin")
    if not isinstance(margin, dict) or not {"ratio", "slack_ms"} <= set(margin):
        raise ValueError("box overhead baseline has no margin")
    if not isinstance(data.get("platforms"), dict):
        raise ValueError("box overhead baseline has no platforms")
    return data


def overheads(
    summaries: list[dict[str, Any]],
    platform: str,
    listed: frozenset[str] = frozenset(),
    *,
    only_listed: bool = False,
) -> list[int]:
    """Box minus host milliseconds for every contained command that behaved the same in both runs.

    ``listed`` names launches with a limit of their own, as ``case:command index``. They are left
    out, or, with ``only_listed``, they are the only ones returned.
    """
    values: list[int] = []
    for summary in summaries:
        if summary.get("platform") != platform:
            raise ValueError(f"a summary is for {summary.get('platform')!r}, not {platform!r}")
        for case in summary.get("cases", []):
            for row in case.get("differential", []):
                box, host = row.get("duration_ms"), row.get("host_duration_ms")
                if (
                    row.get("route") == "rewritten"
                    and row.get("verdict") == "same"
                    and type(box) is int
                    and type(host) is int
                    and (f"{case.get('id')}:{row.get('index')}" in listed) is only_listed
                ):
                    values.append(box - host)
    return values


def limit(recorded: int, margin: dict[str, Any]) -> int:
    """The most a measured value may reach: past both the ratio and the slack over the baseline."""
    return int(max(recorded * float(margin["ratio"]), recorded + int(margin["slack_ms"])))


def missing_shards(summaries: list[dict[str, Any]]) -> str | None:
    """Why the summaries are not the whole lane, or ``None`` when every shard is present once."""
    marks = [summary.get("shard") for summary in summaries]
    if all(mark is None for mark in marks):
        return None if len(summaries) == 1 else "unsharded summaries were given more than once"
    if any(not (isinstance(mark, list) and len(mark) == 2) for mark in marks):
        return "a summary has no shard mark while others do"
    counts = {mark[1] for mark in marks}
    if len(counts) != 1:
        return "the summaries come from lanes split in different ways"
    indexes = sorted(mark[0] for mark in marks)
    if indexes != list(range(counts.pop())):
        return f"shards {indexes} are not the whole lane"
    return None


def build_report(summaries: list[dict[str, Any]], platform: str, baseline: dict[str, Any]) -> dict[str, Any]:
    recorded = baseline["platforms"].get(platform) or {}
    apart = recorded.get("listed_launches") or {}
    listed = frozenset(apart.get("commands", ()))
    values = overheads(summaries, platform, listed)
    p50, p95 = percentile(values, 0.5), percentile(values, 0.95)
    apart_values = overheads(summaries, platform, listed, only_listed=True)
    apart_p50, apart_p95 = percentile(apart_values, 0.5), percentile(apart_values, 0.95)
    failures: list[str] = []
    incomplete = missing_shards(summaries)
    if incomplete:
        failures.append(f"the benchmark needs every shard: {incomplete}")
    if len(values) < MIN_COMMANDS:
        failures.append(f"only {len(values)} contained commands were timed; the benchmark needs {MIN_COMMANDS}")
    for source, label, name, measured in (
        (recorded, "", "p50_ms", p50),
        (recorded, "", "p95_ms", p95),
        (apart, "listed launches ", "p50_ms", apart_p50),
        (apart, "listed launches ", "p95_ms", apart_p95),
    ):
        base = source.get(name)
        if type(base) is int and measured is not None and measured > limit(base, baseline["margin"]):
            failures.append(
                f"{label}{name} {measured} is past the limit {limit(base, baseline['margin'])} "
                f"(baseline {base}, recorded {source.get('recorded', 'unknown')})"
            )
    ranking = rank_stages([case for summary in summaries for case in summary.get("cases", [])])
    costliest = next((row for row in ranking if row["p50_ms"] is not None), None)
    return {
        "schema": REPORT_SCHEMA,
        "platform": platform,
        "commands": len(values),
        "p50_ms": p50,
        "p95_ms": p95,
        "target_p95_ms": TARGET_P95_MS,
        "meets_target": p95 is not None and p95 <= TARGET_P95_MS,
        "gap_to_target_ms": None if p95 is None else max(0, p95 - TARGET_P95_MS),
        "baseline": {key: recorded.get(key) for key in ("p50_ms", "p95_ms", "recorded")},
        "limits": {
            name: limit(recorded[name], baseline["margin"]) if type(recorded.get(name)) is int else None
            for name in ("p50_ms", "p95_ms")
        },
        "costliest_stage": costliest["stage"] if costliest else None,
        "stage_ranking": ranking,
        "floor": recorded.get("floor"),
        "listed_launches": {"commands": len(apart_values), "p50_ms": apart_p50, "p95_ms": apart_p95},
        "failures": failures,
    }


def no_box_report(platform: str) -> dict[str, Any]:
    """Windows has no workspace-write box yet (ADR 0031), so there is no overhead to time.

    The report says so instead of staying silent or timing nothing, and it passes: a platform that
    cannot contain a command adds no contained-entry time. It turns into a measured report when the
    box lands and the platform joins ``PLATFORMS``.
    """
    return {"schema": REPORT_SCHEMA, "platform": platform, "box": "none", "failures": []}


def render(report: dict[str, Any]) -> str:
    if report.get("box") == "none":
        return (
            f"### Box entry overhead on {report['platform']}\n\n"
            "No box: this platform has no workspace-write box yet, so there is no overhead to time.\n"
        )
    lines = [
        f"### Box entry overhead on {report['platform']}",
        "",
        f"Contained commands timed: {report['commands']}. p50 {report['p50_ms']} ms, p95 {report['p95_ms']} ms; "
        f"target p95 {report['target_p95_ms']} ms ({'met' if report['meets_target'] else 'not met'}).",
        f"Baseline p50 {report['baseline']['p50_ms']} ms, p95 {report['baseline']['p95_ms']} ms; "
        f"limits p50 {report['limits']['p50_ms']} ms, p95 {report['limits']['p95_ms']} ms.",
        "",
        "| Stage | Runs | p50 ms | p95 ms |",
        "| --- | ---: | ---: | ---: |",
    ]
    lines += [
        f"| {row['stage']} | {row['runs']} | {row['p50_ms']} | {row['p95_ms']} |" for row in report["stage_ranking"]
    ]
    if report["listed_launches"]["commands"]:
        apart = report["listed_launches"]
        lines += [
            "",
            f"Launches with their own limit: {apart['commands']}. p50 {apart['p50_ms']} ms, p95 {apart['p95_ms']} ms.",
        ]
    if report["floor"]:
        lines += ["", f"Recorded floor: {report['floor']}"]
    lines += [""] + [f"FAIL: {failure}" for failure in report["failures"]]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--platform", required=True, choices=(*PLATFORMS, "windows"))
    parser.add_argument("--baseline", type=Path, default=BASELINE)
    parser.add_argument("--report", type=Path, help="Write the JSON report here")
    parser.add_argument("--markdown", type=Path, help="Write the Markdown report here")
    parser.add_argument("summaries", nargs="*", type=Path, help="Each shard's summary.json")
    args = parser.parse_args(argv)
    if args.platform == "windows":
        report = no_box_report(args.platform)
    else:
        if not args.summaries:
            parser.error("the summaries of the lane are required")
        summaries = [json.loads(path.read_text(encoding="utf-8")) for path in args.summaries]
        report = build_report(summaries, args.platform, load_baseline(args.baseline))
    text = render(report)
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 1 if report["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
