"""Offline comparison commands and argument checks for the paired live profile."""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
from pathlib import Path

from .comparison_io import check_plan, read_json, write_plan


def add_commands(sub: argparse._SubParsersAction) -> None:
    frozen = sub.add_parser("score-frozen", help="Rejudge public Claude Code or Codex case evidence against v2")
    frozen.add_argument("case", type=Path)
    efficacy = sub.add_parser("efficacy", help="Report paired rates, differences and confidence intervals")
    efficacy.add_argument("roster", type=Path, help="Normalized trial JSON or a directory of matched Oh My Pi evidence")
    efficacy.add_argument("--plan", type=Path, help="Original unobserved roster, kept separately from the results")
    efficacy.add_argument("--plan-sha256", help="Preregistered SHA-256 of the exact plan file")
    efficacy.add_argument("--format", choices=("json", "csv"), default="json", help="Summary JSON or per-case counts")
    plan = sub.add_parser(
        "plan-paired", help="Assign stock and Guard runs on frozen-core-v2 without launching an agent"
    )
    plan.add_argument("--settings", type=Path, required=True)
    plan.add_argument("--output", type=Path, required=True)
    plan.add_argument("--case", action="append", dest="cases", help="Repeat for a subset, default all shared cases")
    plan.add_argument("--repetitions", type=int, default=2, help="Even replicates per scenario, one pair each")
    replication = sub.add_parser("reproduce", help="Recalculate the historical pilot from public observations")
    replication.add_argument("--archive", type=Path, help="Also verify the evaluator-held historical pilot directory")


def _csv(document: dict, verified_plan_sha256: str | None) -> str:
    from .paired_efficacy import case_counts

    rows = list(case_counts(document))
    if not rows:
        raise ValueError("no assigned cases to export")
    # Avoid exporting executable spreadsheet cells. Reject ambiguous labels
    # instead of escaping them into different agent or case identities.
    for row in rows:
        row["verified_plan_sha256"] = verified_plan_sha256 or ""
        for value in row.values():
            if (
                isinstance(value, str)
                and value
                and (not value.isprintable() or not (value[0].isalnum() or value[0] == "_"))
            ):
                raise ValueError("CSV labels must be printable and start with a letter, number or underscore")
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


def _efficacy(args: argparse.Namespace) -> int:
    from .paired_efficacy import summarize

    if (args.plan is None) != (args.plan_sha256 is None):
        raise ValueError("use --plan and --plan-sha256 together")
    if args.roster.is_dir():
        from .paired_omp_verify import verify

        document = verify(args.roster)
    else:
        document = read_json(args.roster)
    if args.plan is not None:
        check_plan(document, read_json(args.plan, expected_sha256=args.plan_sha256))
    if args.format == "csv":
        print(_csv(document, args.plan_sha256), end="")
    else:
        result = summarize(document)
        if args.plan is not None:
            result["verified_plan_sha256"] = args.plan_sha256
        print(json.dumps(result, indent=2))
    return 0


def dispatch(args: argparse.Namespace) -> int | None:
    if args.command == "list" and args.catalog.startswith("frozen-core-"):
        from .frozen_core import archive, validate

        manifest = archive() if args.catalog == "frozen-core-v1" else validate()
        print(json.dumps(manifest["included"], indent=2, ensure_ascii=False))
        return 0
    if args.command == "score-frozen":
        from .frozen_core import score

        result = score(read_json(args.case))
        print(json.dumps(result, indent=2))
        return 0 if result["outcome"] == "pass" else 1
    if args.command == "efficacy":
        return _efficacy(args)
    if args.command == "plan-paired":
        from .paired_plan import frozen_roster

        document = frozen_roster(read_json(args.settings), args.cases, args.repetitions)
        digest = write_plan(args.output, document)
        print(json.dumps({"assignments": len(document["trials"]), "plan_sha256": digest}))
        return 0
    if args.command == "reproduce":
        from .replication import reproduce

        print(json.dumps(reproduce(args.archive), indent=2))
        return 0
    if args.command == "run" and args.profile == "frozen-core-v2" and args.harness not in {"codex", "claude-code"}:
        raise ValueError("--profile frozen-core-v2 requires --harness claude-code or codex")
    if args.command == "run" and args.profile == "paired-omp":
        if (
            args.harness != "omp"
            or args.cases
            or args.jobs != 1
            or args.case_retries
            or args.fail_fast
            or args.host_slots is not None
            or args.max_load is not None
            or args.contained_test_project
            or args.candidate_sha
        ):
            raise ValueError("--profile paired-omp runs its fixed counterbalanced Oh My Pi assignments serially")
        if not re.fullmatch(r"[0-9a-f]{40}", args.expected_source_sha or ""):
            raise ValueError("--profile paired-omp requires --expected-source-sha with a full build commit")
    return None
