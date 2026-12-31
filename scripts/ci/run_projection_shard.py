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


def _parse(argv: Sequence[str]) -> argparse.Namespace:
    """Split this script's own options from the pytest arguments after ``--``."""
    own = list(argv)
    pytest_args: list[str] = []
    if "--" in own:
        separator = own.index("--")
        own, pytest_args = own[:separator], own[separator + 1 :]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage-resources", action="store_true")
    parser.add_argument(
        "--select-in-pytest",
        action="store_true",
        help="run without a shard file because a pytest plugin selects this shard's tests",
    )
    parser.add_argument("shard_file", type=Path, nargs="?")
    args = parser.parse_args(own)
    if args.select_in_pytest != (args.shard_file is None):
        parser.error("name a shard file, or use --select-in-pytest without one")
    if args.select_in_pytest and args.coverage_resources:
        parser.error("--coverage-resources needs a shard file")
    args.pytest_args = pytest_args
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Reconcile downloaded projections before running the assigned tests once."""
    args = _parse(sys.argv[1:] if argv is None else argv)
    pytest_args = args.pytest_args
    if args.shard_file is not None:
        # Fail early for a missing plan; pytest still validates its complete node list.
        args.shard_file.read_text(encoding="utf-8")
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
