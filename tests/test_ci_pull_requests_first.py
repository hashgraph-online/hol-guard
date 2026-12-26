"""Full runs on main and the release pull request leave runners for other pull requests."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
JOBS = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
LIMIT = re.compile(
    r"\$\{\{ \(github\.ref == 'refs/heads/main' \|\| startsWith\(github\.head_ref, 'release-please--'\)\)"
    r" && (\d+) \|\| (\d+) \}\}"
)
# `github.ref` is main for its pushes, manual runs and schedule, but not for release branches.
# GitHub refuses a matrix with more jobs than this, so it never holds a pull request back.
MATRIX_MAXIMUM = 256


def test_only_main_and_the_release_pull_request_take_turns() -> None:
    for name in ("native-gates", "coverage"):
        strategy = JOBS[name]["strategy"]
        match = LIMIT.fullmatch(strategy["max-parallel"])
        assert match is not None
        shared, ordinary = map(int, match.groups())
        assert ordinary == MATRIX_MAXIMUM
        assert 24 <= shared <= 64
        # A held shard still runs: one failure must not cancel the ones waiting their turn.
        assert strategy["fail-fast"] is False
