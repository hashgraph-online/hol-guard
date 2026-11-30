#!/usr/bin/env python3
"""Small deterministic release gate for the alpha capability boundary."""

from __future__ import annotations

import argparse
import re
import sys


ALPHA = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)a([1-9][0-9]*)$")


def canonical_alpha(version: str) -> bool:
    match = ALPHA.fullmatch(version)
    if match is None:
        return False
    return all(part == "0" or not part.startswith("0") for part in match.groups())


def eligible(version: str, build_sha: str) -> bool:
    return canonical_alpha(version) and bool(re.fullmatch(r"[0-9a-f]{40}", build_sha))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--build-sha", required=True)
    args = parser.parse_args()
    allowed = eligible(args.version, args.build_sha)
    print("agent_network_alpha_eligible=true" if allowed else "agent_network_alpha_eligible=false")
    return 0 if allowed else 1


if __name__ == "__main__":
    sys.exit(main())
