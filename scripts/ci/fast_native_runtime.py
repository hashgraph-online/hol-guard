"""Build a pull request's native programs from compiler state that main saved.

The compiler can reuse the work of an earlier build when it still has that
build's incremental state, so main saves the state of the same build and ordinary
pull requests start from it. Cargo and rustc check every reused piece against the
current source; missing or stale state only makes the build slower.

On macOS and Windows the two largest crates are not optimized. The Linux
evaluators keep the optimization level, because the gates review real commands
against the hook's time limit. They are compiled in more, smaller units without
optimizing across them, so a change recompiles only the units it touches.

Nothing here builds a shipped file. Main, the release pull request and every
release build use the ordinary release profile.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import IO, NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci.compiler_state import remove_state

LARGE_CRATES = ("guard-command", "hol-guard-runtime")
MANIFEST = "rust/Cargo.toml"
RELEASE = Path("rust/target/release")
LOST_SESSION = "failed to create dependency graph"


def build_command(evaluators: bool = False) -> list[str]:
    command = ["cargo", "build", "--manifest-path", MANIFEST, "--locked", "--release"]
    command += ["-p", "hol-guard-runtime", "--bin", "hol-guard-runtime", "--timings"]
    if evaluators:
        return [*command, "-p", "guard-command", "--bin", "guard-command-source"]
    for crate in LARGE_CRATES:
        command += ["--config", f"profile.release.package.{crate}.opt-level=0"]
    return command


def build_environment(base: Mapping[str, str], evaluators: bool = False) -> dict[str, str]:
    """Turn on incremental, multi-threaded compilation for this build alone."""
    environment = dict(base)
    environment.pop("RUSTC_WRAPPER", None)
    environment.update(CARGO_INCREMENTAL="1", RUSTC_BOOTSTRAP="1", RUSTFLAGS="-Z threads=4")
    if evaluators:
        environment.update(CARGO_PROFILE_RELEASE_CODEGEN_UNITS="256", CARGO_PROFILE_RELEASE_LTO="off")
    return environment


class Outcome(NamedTuple):
    """How one Cargo run ended."""

    code: int
    # The source itself does not compile, so no other settings will help.
    rejected: bool = False
    # The compiler deleted its own open session, which leaves saved state intact.
    lost_session: bool = False


def run(command: Sequence[str], root: Path, environment: Mapping[str, str], stdout: IO[str] | None = None) -> Outcome:
    """Run Cargo, show its errors, and say why it failed."""
    process = subprocess.Popen(
        command,
        cwd=root,
        env=environment,
        stdout=stdout,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert process.stderr is not None
    rejected = plain_error = lost_session = False
    for line in process.stderr:
        sys.stderr.write(line)
        # Syntax and lint errors have no code, but unlike a linker or compiler
        # failure they point at a source line right after the message.
        rejected = rejected or line.startswith("error[E") or (plain_error and line.lstrip().startswith("--> "))
        plain_error = line.startswith("error:") and "internal compiler error" not in line
        lost_session = lost_session or LOST_SESSION in line
    return Outcome(process.wait(), rejected, lost_session)


def build_from_state(
    command: Sequence[str], root: Path, environment: Mapping[str, str], stdout: IO[str] | None = None
) -> Outcome:
    """Run one incremental build, once more if the compiler lost its open session.

    A compiler that takes a while to load a large state can mistake its own new
    session for an abandoned one. The saved state is untouched, and the second
    try loads it from memory.
    """
    outcome = run(command, root, environment, stdout)
    if outcome.code == 0 or outcome.rejected or not outcome.lost_session:
        return outcome
    print("::warning::The compiler lost its incremental session; trying once more.", flush=True)
    if stdout is not None:
        stdout.seek(0)
        stdout.truncate()
    return run(command, root, environment, stdout)


def build(root: Path, environment: Mapping[str, str], evaluators: bool = False) -> int:
    """Build with the fast settings, or with the compiler's stable ones if those fail."""
    command = build_command(evaluators)
    outcome = build_from_state(command, root, build_environment(environment, evaluators))
    if outcome.code == 0 or outcome.rejected:
        return outcome.code
    print("::warning::The fast build failed; building again without saved state.", flush=True)
    remove_state(root / RELEASE)
    return run(command, root, environment).code


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build",))
    parser.add_argument("--evaluators", action="store_true", help="build both optimized Linux evaluators")
    arguments = parser.parse_args(argv)
    return build(Path.cwd(), os.environ, arguments.evaluators)


if __name__ == "__main__":
    sys.exit(main())
