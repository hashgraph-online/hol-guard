"""CLI runner for the HOL Guard Repair-Storm Emulator (scenarios S1-S7)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .scenarios import run_all_scenarios


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run HOL Guard Repair-Storm load and fault emulation scenarios.")
    parser.add_argument("--profile", choices=("ci", "soak"), default="ci")
    parser.add_argument(
        "--scenarios",
        nargs="+",
        default=None,
        help="Optional subset of scenario IDs (S1..S7). Defaults to all.",
    )
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON report path.")
    parser.add_argument(
        "--assert-slo",
        action="store_true",
        help="Exit non-zero if any scenario fails its target SLO.",
    )
    args = parser.parse_args(argv)
    results = run_all_scenarios(profile=args.profile, selected=args.scenarios)
    payload = {
        "profile": args.profile,
        "results": [item.to_dict() for item in results],
    }
    encoded = json.dumps(payload, indent=2)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    if args.assert_slo and any(not item.slo_passed for item in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
