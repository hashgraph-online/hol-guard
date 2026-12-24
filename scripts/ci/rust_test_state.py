"""Compile one Rust test partition from compiler state that main saved.

The required workspace job still runs every test itself. This only compiles the
test programs first, starting from the state of main's build of the same
partition. Cargo and rustc check each reused piece against the current source.
If the build fails for any reason other than the source, the state is dropped
and the job compiles from nothing.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci.compiler_state import remove_state
from scripts.ci.fast_native_runtime import MANIFEST, build_from_state

DEBUG = Path("rust/target/debug")
PACKAGES = {
    "core": ("--workspace", "--exclude", "guard-command", "--exclude", "hol-guard-runtime"),
    "command": ("--package", "guard-command"),
    "runtime": ("--package", "hol-guard-runtime"),
}


def partition(check: str) -> str:
    """Name the partition a workspace check compiles; its shards share one build."""
    name = check.removeprefix("test-")
    head, _, shard = name.rpartition("-")
    name = head if shard.isdigit() else name
    if name not in PACKAGES:
        raise ValueError(f"unsupported test partition: {check}")
    return name


def build_command(check: str) -> list[str]:
    command = ["cargo", "nextest", "run", "--no-run", "--manifest-path", MANIFEST, "--locked", "--all-targets"]
    return [*command, *PACKAGES[partition(check)], "--timings"]


def build(check: str, root: Path, environment: Mapping[str, str]) -> tuple[int, dict[str, str]]:
    """Compile the tests; return the exit code and settings for the job's later steps."""
    settings = {"CARGO_INCREMENTAL": "1", "HOL_GUARD_CI_SCCACHE": "off"}
    outcome = build_from_state(build_command(check), root, {**environment, **settings})
    if outcome.code == 0:
        return 0, {**settings, "HOL_GUARD_CI_TESTS_BUILT": "true"}
    if outcome.rejected:
        return outcome.code, {}
    print("::warning::Compiling from saved state failed; the job compiles from nothing.", flush=True)
    remove_state(root / DEBUG)
    return 0, {**settings, "CARGO_INCREMENTAL": "0"}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", required=True, help="workspace check whose tests to compile")
    arguments = parser.parse_args(argv)
    installed = subprocess.run(
        [sys.executable, str(Path(__file__).with_name("install_nextest.py"))],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    environment = {**os.environ, "PATH": installed.stdout.strip() + os.pathsep + os.environ["PATH"]}
    code, settings = build(arguments.check, Path.cwd(), environment)
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as stream:
        stream.writelines(f"{name}={value}\n" for name, value in settings.items())
    return code


if __name__ == "__main__":
    sys.exit(main())
