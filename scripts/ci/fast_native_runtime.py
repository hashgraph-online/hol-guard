"""Build a pull request's native programs from compiler state that main saved.

The compiler can reuse the work of an earlier build when it still has that
build's incremental state, so main saves the state of the same build and ordinary
pull requests start from it. Cargo and rustc check every reused piece against the
current source; missing or stale state only makes the build slower.

On macOS and Windows the two largest crates are not optimized. The Linux
evaluators keep every optimization flag, because the gates review real commands
against the hook's time limit.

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
from datetime import datetime, timezone
from pathlib import Path

LARGE_CRATES = ("guard-command", "hol-guard-runtime")
SAVE_INTERVAL_HOURS = 6
MANIFEST = "rust/Cargo.toml"
RELEASE = Path("rust/target/release")
STATE_DIRECTORIES = (".fingerprint", "build", "deps", "incremental")


def period(now: datetime) -> str:
    """Name the six-hour window that shares one saved state."""
    return f"{now:%Y%m%d}-{now.hour // SAVE_INTERVAL_HOURS}"


def build_command(evaluators: bool = False) -> list[str]:
    command = ["cargo", "build", "--manifest-path", MANIFEST, "--locked", "--release"]
    command += ["-p", "hol-guard-runtime", "--bin", "hol-guard-runtime", "--timings"]
    if evaluators:
        return [*command, "-p", "guard-command", "--bin", "guard-command-source"]
    for crate in LARGE_CRATES:
        command += ["--config", f"profile.release.package.{crate}.opt-level=0"]
    return command


def build_environment(base: Mapping[str, str]) -> dict[str, str]:
    """Turn on incremental, multi-threaded compilation for this build alone."""
    environment = dict(base)
    environment.pop("RUSTC_WRAPPER", None)
    environment.update(CARGO_INCREMENTAL="1", RUSTC_BOOTSTRAP="1", RUSTFLAGS="-Z threads=4")
    return environment


def remove_state(release: Path) -> None:
    for name in STATE_DIRECTORIES:
        shutil.rmtree(release / name, ignore_errors=True)


def run(command: Sequence[str], root: Path, environment: Mapping[str, str]) -> tuple[int, bool]:
    """Run Cargo, show its output, and say whether the source itself was rejected."""
    process = subprocess.Popen(
        command, cwd=root, env=environment, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace"
    )
    assert process.stderr is not None
    rejected = plain_error = False
    for line in process.stderr:
        sys.stderr.write(line)
        # Syntax and lint errors have no code, but unlike a linker or compiler
        # failure they point at a source line right after the message.
        rejected = rejected or line.startswith("error[E") or (plain_error and line.lstrip().startswith("--> "))
        plain_error = line.startswith("error:") and "internal compiler error" not in line
    return process.wait(), rejected


def build(root: Path, environment: Mapping[str, str], evaluators: bool = False) -> int:
    """Build with the fast settings, or with the compiler's stable ones if those fail."""
    command = build_command(evaluators)
    code, rejected = run(command, root, build_environment(environment))
    if code == 0 or rejected:
        return code
    print("::warning::The fast build failed; building again without saved state.", flush=True)
    remove_state(root / RELEASE)
    return run(command, root, environment)[0]


def trim(release: Path) -> int | None:
    """Drop finished programs and libraries that a fresh checkout always rebuilds.

    Returns None when the ordinary build ran instead and left no state to save.
    """
    incremental = release / "incremental"
    # Cargo creates the directory for an ordinary build too, but leaves it empty.
    if not incremental.is_dir() or not any(incremental.iterdir()):
        return None
    # Each incremental directory is named after the crate it belongs to.
    members = {path.name.rpartition("-")[0] for path in (release / "incremental").iterdir()}
    removed = 0
    for path in (release / "deps").iterdir():
        name = path.name.split(".", 1)[0].rpartition("-")[0]
        if path.is_file() and (name in members or name.removeprefix("lib") in members):
            path.unlink()
            removed += 1
    return removed


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "period", "trim"))
    parser.add_argument("--evaluators", action="store_true", help="build both optimized Linux evaluators")
    arguments = parser.parse_args(argv)
    if arguments.command == "period":
        print(f"period={period(datetime.now(timezone.utc))}")
        return 0
    if arguments.command == "trim":
        removed = trim(RELEASE)
        if removed is None:
            print("::warning::The fast build left no state, so none is saved.", file=sys.stderr)
        else:
            print(f"Removed {removed} rebuilt files from the saved state", file=sys.stderr)
        print(f"saved={str(removed is not None).lower()}")
        return 0
    return build(Path.cwd(), os.environ, arguments.evaluators)


if __name__ == "__main__":
    sys.exit(main())
