"""Build a pull request's native programs from compiler state that main saved.

The compiler can reuse the work of an earlier build when it still has that
build's incremental state, so main saves the state of the same build and ordinary
pull requests start from it. Files are dated by content first, so Cargo rebuilds
exactly the crates whose inputs differ, and rustc checks every piece it reuses
against the current source. Missing or stale state only makes the build slower.

On macOS and Windows the two largest crates are not optimized. The Linux
evaluators keep the optimization level, because the gates review real commands
against the hook's time limit. Every build is compiled in small units without
optimizing across them, so a change recompiles only the units it touches.

The macOS runtime is compiled on Linux, where the same build is faster and takes
about as long every time. A Mac then links and tests it; see darwin_cross.py.

Nothing here builds a shipped file. Main, the release pull request and every
release build use the ordinary release profile.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import IO, NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci import darwin_cross
from scripts.ci.compiler_state import PlacementIncompleteError, remove_state, validate_profile
from scripts.ci.source_ids import SourceIdentityError, capture, date_sources, record_verified

LARGE_CRATES = ("guard-command", "hol-guard-runtime")
MANIFEST = "rust/Cargo.toml"
TARGET_DIRECTORY = Path("rust/target")
RELEASE = TARGET_DIRECTORY / "release"
RUNTIME = "hol-guard-runtime"
# The compiler makes up to two units for each module. Above this limit it merges
# the smallest ones, and then adding one module changes which units are merged,
# so nearly all of them compile again. The limit has to exceed any crate's count.
CODEGEN_UNITS = "100000"
LOST_SESSION = "failed to create dependency graph"
DARWIN_TOOLS = TARGET_DIRECTORY / "darwin-tools"
# What a Mac links from the build on Linux: the runtime, and the tests below.
RUNTIME_BUNDLE = f"{RUNTIME}.bundle"
# Tests that only a Mac can run, by the crate that holds them.
MAC_TEST_BUNDLES = {
    "guard-browser-relay": "download-mark-tests.bundle",
    "guard-folder-read": "folder-read-tests.bundle",
    "guard-undo-journal": "undo-journal-tests.bundle",
}


def build_command(evaluators: bool = False, darwin: bool = False) -> list[str]:
    command = ["cargo", "build", "--manifest-path", MANIFEST, "--locked", "--release"]
    command += ["-p", "hol-guard-runtime", "--bin", "hol-guard-runtime", "--timings"]
    if evaluators:
        return [*command, "-p", "guard-command", "--bin", "guard-command-source"]
    if darwin:
        command += ["--target", darwin_cross.TARGET, *darwin_cross.CARGO_OPTIONS]
    for crate in LARGE_CRATES:
        command += ["--config", f"profile.release.package.{crate}.opt-level=0"]
    return command


def mac_tests_command() -> list[str]:
    """Compile the tests that only a Mac can run."""
    command = ["cargo", "test", "--no-run", "--message-format=json-render-diagnostics"]
    command += ["--manifest-path", MANIFEST, "--locked", "--release", "--lib"]
    for crate in MAC_TEST_BUNDLES:
        command += ["-p", crate]
    return [*command, "--target", darwin_cross.TARGET, *darwin_cross.CARGO_OPTIONS]


def build_environment(base: Mapping[str, str]) -> dict[str, str]:
    """Turn on incremental, multi-threaded compilation."""
    environment = dict(base)
    environment.pop("RUSTC_WRAPPER", None)
    environment.update(CARGO_INCREMENTAL="1", RUSTC_BOOTSTRAP="1", RUSTFLAGS="-Z threads=4")
    environment.update(CARGO_PROFILE_RELEASE_CODEGEN_UNITS=CODEGEN_UNITS, CARGO_PROFILE_RELEASE_LTO="off")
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


def bundle_for_a_mac(root: Path, environment: Mapping[str, str]) -> int:
    """Compile the Mac-only tests too, and put every bundle where a host build leaves the runtime."""
    with tempfile.TemporaryFile("w+", encoding="utf-8") as messages:
        outcome = build_from_state(mac_tests_command(), root, environment, messages)
        if outcome.code != 0:
            return outcome.code
        messages.seek(0)
        built = [json.loads(line) for line in messages if line.startswith("{")]
    programs = [message for message in built if message.get("executable")]
    tests = {message["target"]["name"].replace("_", "-"): Path(message["executable"]) for message in programs}
    release = root / RELEASE
    release.mkdir(parents=True, exist_ok=True)
    shutil.copy2(root / TARGET_DIRECTORY / darwin_cross.TARGET / "release" / RUNTIME, release / RUNTIME_BUNDLE)
    for crate, bundle in MAC_TEST_BUNDLES.items():
        shutil.copy2(tests[crate], release / bundle)
    return 0


def _remove_unproven_outputs(root: Path, profiles: list[Path], evaluators: bool, darwin: bool) -> None:
    for profile in profiles:
        # A failed source proof must not publish any executable or link bundle.
        try:
            expected = root.resolve() / profile.relative_to(root)
            resolved = profile.resolve()
        except RuntimeError as error:
            # Python 3.12 raises RuntimeError for a symlink loop.
            raise SourceIdentityError("native output profile identity changed") from error
        if resolved != expected:
            raise SourceIdentityError("native output profile identity changed")
        validate_profile(profile, root)
    failure: OSError | None = None

    def remove_output(path: Path) -> None:
        nonlocal failure
        try:
            path.unlink(missing_ok=True)
        except OSError as error:
            if failure is None:
                failure = error

    for profile in profiles:
        for program in (RUNTIME, "guard-command-source") if evaluators else (RUNTIME,):
            for suffix in ("", ".exe"):
                remove_output(profile / (program + suffix))
        if darwin:
            for bundle in (RUNTIME_BUNDLE, *MAC_TEST_BUNDLES.values()):
                for suffix in ("", ".zst"):
                    remove_output(profile / (bundle + suffix))
    if failure is not None:
        raise failure


def _reject_unproven_outputs(root: Path, profiles: list[Path], evaluators: bool, darwin: bool) -> int:
    print("::error::Native compiler source identity changed or was unavailable.", flush=True)
    _remove_unproven_outputs(root, profiles, evaluators, darwin)
    for profile in profiles:
        remove_state(profile)
    return 1


def _clear_for_retry(root: Path, profiles: list[Path], evaluators: bool, darwin: bool) -> None:
    try:
        for profile in profiles:
            remove_state(profile)
    except (OSError, ValueError, PlacementIncompleteError) as failure:
        # Do not attempt another state mutation after failed cleanup. Discard
        # only the known output names, preserving the original terminal error.
        try:
            _remove_unproven_outputs(root, profiles, evaluators, darwin)
        except (OSError, ValueError) as output_failure:
            raise failure from output_failure
        raise


def build(root: Path, environment: Mapping[str, str], evaluators: bool = False, darwin: bool = False) -> int:
    """Build with the fast settings, or with the compiler's stable ones if those fail."""
    command = build_command(evaluators, darwin)
    profiles = [root / RELEASE]
    if darwin:
        profiles.append(root / TARGET_DIRECTORY / darwin_cross.TARGET / "release")
        darwin_cross.install_tools(root.resolve() / DARWIN_TOOLS)
        environment = darwin_cross.environment(environment, root.resolve() / DARWIN_TOOLS)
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
        _clear_for_retry(root, profiles, evaluators, darwin)
        before = capture(root)
    if before is None:
        return _reject_unproven_outputs(root, profiles, evaluators, darwin)
    chosen = build_environment(environment)
    if evaluators and sys.platform == "linux":
        # The Ubuntu 24.04 evaluator keeps thousands of incremental codegen units.
        # Pack relative relocations so the executable fits the 128 MiB offline
        # object limit without changing command optimization or release builds.
        chosen["RUSTFLAGS"] += " -C link-arg=-Wl,-z,pack-relative-relocs"
    outcome = build_from_state(command, root, chosen)
    if outcome.code != 0 and not outcome.rejected:
        print("::warning::The fast build failed; building again without saved state.", flush=True)
        _clear_for_retry(root, profiles, evaluators, darwin)
        before = capture(root)
        if before is None:
            return _reject_unproven_outputs(root, profiles, evaluators, darwin)
        chosen = dict(environment)
        outcome = run(command, root, chosen)
    if outcome.code != 0:
        return outcome.code
    # Both Darwin link bundles and both compiler profiles share one source proof.
    if darwin:
        code = bundle_for_a_mac(root, chosen)
        if code != 0:
            return code
    stable = before is not None and capture(root) == before
    if stable:
        for profile in profiles:
            if not profile.is_dir() or not record_verified(root, profile, before):
                stable = False
                break
    if not stable:
        return _reject_unproven_outputs(root, profiles, evaluators, darwin)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build",))
    kind = parser.add_mutually_exclusive_group()
    kind.add_argument("--evaluators", action="store_true", help="build both optimized Linux evaluators")
    kind.add_argument("--darwin", action="store_true", help="compile the macOS runtime for a Mac to link")
    arguments = parser.parse_args(argv)
    return build(Path.cwd(), os.environ, arguments.evaluators, arguments.darwin)


if __name__ == "__main__":
    sys.exit(main())
