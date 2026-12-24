"""Check the generated catalogs while Cargo is still compiling the runtime.

The first and longest part of the check needs only guard-command-source, which
Cargo finishes well before the runtime. `start` leaves a process behind that
waits for that program and then runs the ordinary check. That check only reads
until `finish` reports the end of the build, because the build rejects its own
output when a file in the checkout changes while it runs. `finish` then waits
for the check, prints its output and passes its result on. A check that never
began, or one that used different programs from those the build left, exits with
NOT_CHECKED so the caller runs it itself.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPILER = "rust/target/release/guard-command-source"
RUNTIME = "rust/target/release/hol-guard-runtime"
CHECK = "scripts/ci/verify_native_command_program.py"
BUILT = "built"
NOT_CHECKED = 3
WAIT_SECONDS = 1200.0


def _digest(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def _write(path: Path, value: dict[str, object]) -> None:
    pending = path.with_suffix(".pending")
    pending.write_text(json.dumps(value), encoding="utf-8")
    pending.replace(path)


def _claim(directory: Path) -> bool:
    """Creating a directory succeeds once, so the check runs early or later, never both."""
    try:
        (directory / "claim").mkdir()
    except FileExistsError:
        return False
    return True


def start(directory: Path, root: Path = ROOT) -> int:
    """Leave the waiting check behind; the build in the next step feeds it."""
    if (root / COMPILER).exists() or (root / RUNTIME).exists():
        # An older program is not the one this build is about to produce.
        print("A built program is already there; the check runs after the build")
        return 0
    directory.mkdir(parents=True)
    with (directory / "log").open("wb") as log:
        subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), "wait", str(directory), "--root", str(root)],
            cwd=root,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    return 0


def wait(directory: Path, root: Path = ROOT, seconds: float = WAIT_SECONDS) -> int:
    """Run the ordinary check as soon as Cargo has put the program in place."""
    compiler = root / COMPILER
    deadline = time.monotonic() + seconds
    while not compiler.exists():
        if time.monotonic() > deadline:
            return NOT_CHECKED
        time.sleep(0.2)
    if not _claim(directory):
        return NOT_CHECKED
    digest = _digest(compiler)
    # The variables of this step are gone by the time the check ends.
    environment = {**os.environ, "GITHUB_ENV": str(directory / "environment")}
    command = [sys.executable, CHECK, "--compiler", COMPILER, "--prepare-directory"]
    command += ["--wait-for-build", str(directory / BUILT)]
    status = 1
    try:
        status = subprocess.run(command, cwd=root, env=environment, check=False).returncode
    finally:
        _write(directory / "ended", {"compiler": digest, "runtime": _digest(root / RUNTIME), "status": status})
    return status


def finish(directory: Path, root: Path = ROOT, seconds: float = 300.0, grace: float = 5.0) -> int:
    """Pass on the early result, or say that there is none for this program."""
    if not directory.is_dir():
        print("The catalogs were not checked during the build")
        return NOT_CHECKED
    # The build has proven its sources, so the check may write from here on.
    (directory / BUILT).touch()
    # A check that is going to begin does so at once.
    deadline = time.monotonic() + grace
    while not (directory / "claim").exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    if _claim(directory):
        print("The catalog check did not begin during the build")
        return NOT_CHECKED
    ended = directory / "ended"
    deadline = time.monotonic() + seconds
    while not ended.exists():
        if time.monotonic() > deadline:
            print("The catalog check that began during the build did not end", file=sys.stderr)
            return 1
        time.sleep(0.1)
    result = json.loads(ended.read_text(encoding="utf-8"))
    print((directory / "log").read_text(encoding="utf-8", errors="replace"), end="", flush=True)
    if (result["compiler"], result["runtime"]) != (_digest(root / COMPILER), _digest(root / RUNTIME)):
        print("The build replaced a program after the check")
        return NOT_CHECKED
    if result["status"] != 0:
        return 1
    environment_file = os.environ.get("GITHUB_ENV")
    if environment_file:
        with Path(environment_file).open("a", encoding="utf-8") as handle:
            handle.write((directory / "environment").read_text(encoding="utf-8"))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "wait", "finish"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--root", type=Path, default=ROOT)
    arguments = parser.parse_args(argv)
    action = {"start": start, "wait": wait, "finish": finish}[arguments.action]
    return action(arguments.directory.resolve(), arguments.root.resolve())


if __name__ == "__main__":
    raise SystemExit(main())
