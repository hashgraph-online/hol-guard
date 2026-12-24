"""Build a pull request's native programs from compiler state that main saved.

The compiler can reuse the work of an earlier build when it still has that
build's incremental state, so main saves the state of the same build and ordinary
pull requests start from it. Files are dated by content first, so Cargo rebuilds
exactly the crates whose inputs differ, and rustc checks every piece it reuses
against the current source. Missing or stale state only makes the build slower.

On macOS and Windows the two largest crates are not optimized. The Linux
evaluators keep the optimization level, because the gates review real commands
against the hook's time limit. They are compiled in more, smaller units without
optimizing across them, so a change recompiles only the units it touches.

macOS builds the Apple silicon runtime on an Intel machine, because the hosted
Apple silicon ones have less memory than the largest crate needs. The Intel
machine is slow, so this build also splits those crates into more units.

Nothing here builds a shipped file. Main, the release pull request and every
release build use the ordinary release profile.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import IO, NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci.compiler_state import remove_state
from scripts.ci.source_ids import SourceIdentityError, capture, date_sources, record_verified

LARGE_CRATES = ("guard-command", "hol-guard-runtime")
MANIFEST = "rust/Cargo.toml"
TARGET_DIRECTORY = Path("rust/target")
RELEASE = TARGET_DIRECTORY / "release"
RUNTIME = "hol-guard-runtime"
LOST_SESSION = "failed to create dependency graph"
RETRY = Path(__file__).resolve().with_name("rustc_retry.py")


def build_command(evaluators: bool = False, target: str = "") -> list[str]:
    command = ["cargo", "build", "--manifest-path", MANIFEST, "--locked", "--release"]
    command += ["-p", "hol-guard-runtime", "--bin", "hol-guard-runtime", "--timings"]
    if target:
        command += ["--target", target]
    if evaluators:
        return [*command, "-p", "guard-command", "--bin", "guard-command-source"]
    for crate in LARGE_CRATES:
        command += ["--config", f"profile.release.package.{crate}.opt-level=0"]
    return command


def build_environment(base: Mapping[str, str], evaluators: bool = False, target: str = "") -> dict[str, str]:
    """Turn on incremental, multi-threaded compilation."""
    environment = dict(base)
    environment.pop("RUSTC_WRAPPER", None)
    environment.update(CARGO_INCREMENTAL="1", RUSTC_BOOTSTRAP="1", RUSTFLAGS="-Z threads=4")
    if evaluators or target:
        # Smaller pieces mean a change recompiles less code. The programs run as
        # fast as with 256 pieces, which matters to checks that have time limits.
        environment.update(CARGO_PROFILE_RELEASE_CODEGEN_UNITS="1024", CARGO_PROFILE_RELEASE_LTO="off")
    if target:
        # Only macOS builds for another platform, and only there can the compiler
        # lose its session.
        environment["RUSTC_WORKSPACE_WRAPPER"] = str(RETRY)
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


def build(root: Path, environment: Mapping[str, str], evaluators: bool = False, target: str = "") -> int:
    """Build with the fast settings, or with the compiler's stable ones if those fail."""
    command = build_command(evaluators, target)
    profiles = [root / RELEASE]
    if target:
        profiles.append(root / TARGET_DIRECTORY / target / "release")
    before = capture(root)
    try:
        if before is None:
            raise SourceIdentityError("source identity unavailable")
        unchanged = date_sources(root, profiles, expected=before)
        if capture(root) != before:
            raise SourceIdentityError("source changed after dating")
        print(f"Files unchanged since main saved its state: {unchanged}", flush=True)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"::warning::Comparing files with the saved state failed ({type(error).__name__}).", flush=True)
        for profile in profiles:
            remove_state(profile)
        before = capture(root)
    outcome = build_from_state(command, root, build_environment(environment, evaluators, target))
    if outcome.code != 0 and not outcome.rejected:
        print("::warning::The fast build failed; building again without saved state.", flush=True)
        for profile in profiles:
            remove_state(profile)
        before = capture(root)
        outcome = run(command, root, environment)
    if outcome.code != 0:
        return outcome.code
    stable = before is not None and capture(root) == before
    if stable:
        for profile in profiles:
            if profile.is_dir() and not record_verified(root, profile, before):
                stable = False
                break
    if not stable:
        print("::error::Native compiler source identity changed or was unavailable.", flush=True)
        for profile in profiles:
            # A successful compiler may have placed a top-level executable.
            # A failed source proof must never hand that output to the caller.
            expected = root.resolve() / profile.relative_to(root)
            if profile.resolve() != expected:
                raise SourceIdentityError("native output profile identity changed")
            remove_state(profile)
            for program in (RUNTIME, "guard-command-source") if evaluators else (RUNTIME,):
                for suffix in ("", ".exe"):
                    (profile / (program + suffix)).unlink(missing_ok=True)
        return 1
    if target:
        # Callers expect the program where a build for the host leaves it.
        (root / RELEASE).mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / TARGET_DIRECTORY / target / "release" / RUNTIME, root / RELEASE / RUNTIME)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build",))
    parser.add_argument("--evaluators", action="store_true", help="build both optimized Linux evaluators")
    parser.add_argument("--target", default="", help="compile the runtime for this platform instead of the host")
    arguments = parser.parse_args(argv)
    return build(Path.cwd(), os.environ, arguments.evaluators, arguments.target)


if __name__ == "__main__":
    sys.exit(main())
