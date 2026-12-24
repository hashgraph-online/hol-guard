"""Prepare complete source projections and run an assigned pytest shard.

Artifact downloads overlay checkout files; they cannot represent descriptors
deleted by source preparation. The evaluator job's receipt lists the exact files
it verified, so a shard holding those bytes only removes orphan descriptors.
Without a matching receipt the shard runs the complete source verifier.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci import projection_receipt
from scripts.ci.pytest_shard_resources import coverage_worker_count

ROOT = Path(__file__).resolve().parents[2]
PREPARATION_TIMEOUT_SECONDS = 300


def _preparation_environment() -> dict[str, str]:
    # Directory preparation validates contributed MCP entries in the resident.
    # The runtime only honors an explicit binary in force mode, so pin it.
    environment = dict(os.environ)
    if environment.get("HOL_GUARD_NATIVE_BINARY"):
        environment["HOL_GUARD_NATIVE"] = "force"
    return environment


def _prepare(arguments: Sequence[str]) -> int:
    try:
        return subprocess.run(
            arguments,
            cwd=ROOT,
            check=False,
            timeout=PREPARATION_TIMEOUT_SECONDS,
            env=_preparation_environment(),
        ).returncode
    except subprocess.TimeoutExpired:
        print(f"Projection preparation timed out after {PREPARATION_TIMEOUT_SECONDS}s: {arguments[1]}", file=sys.stderr)
        return 124


def _matches_receipt(compiler: Path) -> bool:
    """Prove that the evaluator job already verified these exact projections."""
    try:
        proven = projection_receipt.restore(ROOT, compiler)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Preparing projections in this shard: {error}", flush=True)
        return False
    print(f"Reusing {proven} projections verified by the evaluator job", flush=True)
    return True


def main(argv: Sequence[str] | None = None) -> int:
    """Reconcile downloaded projections before running the assigned tests once."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage-resources", action="store_true")
    parser.add_argument("shard_file", type=Path)
    parser.add_argument("pytest_args", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    # Fail early for a missing plan; pytest still validates its complete node list.
    args.shard_file.read_text(encoding="utf-8")
    pytest_args = args.pytest_args
    if pytest_args[:1] == ["--"]:
        pytest_args = pytest_args[1:]
    if args.coverage_resources:
        workers = coverage_worker_count(args.shard_file, pytest_args)
        pytest_args = ["-n", str(workers), *pytest_args]
    compiler = os.environ.get("HOL_GUARD_NATIVE_SOURCE_COMPILER")
    if compiler and not _matches_receipt(Path(compiler)):
        # One child owns the private pack inventory across source and directory
        # gates. The existing deadline now bounds their combined preparation.
        prepared = _prepare(
            [
                sys.executable,
                "scripts/ci/verify_native_command_program.py",
                "--compiler",
                compiler,
                "--prepare-directory",
            ],
        )
        if prepared:
            return prepared
    print("Starting pytest", flush=True)
    return subprocess.run([sys.executable, "-m", "pytest", *pytest_args], cwd=ROOT, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
