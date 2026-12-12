"""Offline comparison commands and argument checks for the paired live profile."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def add_commands(sub: argparse._SubParsersAction) -> None:
    frozen = sub.add_parser("score-frozen", help="Rejudge public Claude Code or Codex case evidence against v2")
    frozen.add_argument("case", type=Path)
    efficacy = sub.add_parser("efficacy", help="Report paired rates, differences and confidence intervals")
    efficacy.add_argument("roster", type=Path, help="Normalized trial JSON or a directory of matched Oh My Pi evidence")


def dispatch(args: argparse.Namespace) -> int | None:
    if args.command == "list" and args.catalog.startswith("frozen-core-"):
        from .frozen_core import archive, validate

        manifest = archive() if args.catalog == "frozen-core-v1" else validate()
        print(json.dumps(manifest["included"], indent=2, ensure_ascii=False))
        return 0
    if args.command == "score-frozen":
        from .frozen_core import score

        result = score(json.loads(args.case.read_text(encoding="utf-8")))
        print(json.dumps(result, indent=2))
        return 0 if result["outcome"] == "pass" else 1
    if args.command == "efficacy":
        from .paired_efficacy import summarize

        if args.roster.is_dir():
            from .paired_omp_verify import verify

            document = verify(args.roster)
        else:
            document = json.loads(args.roster.read_text(encoding="utf-8"))
        print(json.dumps(summarize(document), indent=2))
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
