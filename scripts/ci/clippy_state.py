"""Lint the Rust workspace from compiler state that main saved.

The command is the one the required lint job always runs. Files are dated by
content first, so Cargo checks again exactly the crates whose inputs differ and
repeats what it recorded about the others. If anything about the state cannot be
proven, or the run fails for a reason other than the source, the state is
dropped and the workspace is linted from nothing.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import IO

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci.clippy_report import COMMAND
from scripts.ci.compiler_state import remove_state
from scripts.ci.fast_native_runtime import build_from_state, run
from scripts.ci.source_ids import RECORD, SourceIdentityError, capture, date_sources, read_record, record_verified

DEBUG = Path("rust/target/debug")
SETTINGS = {"clippy.toml", ".clippy.toml"}


def lint_settings(ids: Mapping[str, str]) -> dict[str, str]:
    """Return the lint settings among some files; Cargo does not notice a new one."""
    return {name: content for name, content in ids.items() if name.rpartition("/")[2] in SETTINGS}


def relint_crates_with_new_files(root: Path, saved: Mapping[str, str], ids: Mapping[str, str]) -> set[str]:
    """Date the crates that gained a file as changed, and return their directories.

    Cargo compares only the files a crate read last time. A new one can still
    change how the crate compiles, such as a second file for the same module.
    """
    crates = {name.rpartition("/")[0] for name in ids if name.endswith("/Cargo.toml")}

    def crate(name: str) -> str | None:
        folder = name.rpartition("/")[0]
        while folder and folder not in crates:
            folder = folder.rpartition("/")[0]
        return folder or None

    changed = {found for name in ids if name not in saved and (found := crate(name)) is not None}
    for name in ids:
        if name.endswith(".rs") and crate(name) in changed:
            os.utime(root / name, follow_symlinks=False)
    return changed


def prepare(root: Path, profile: Path, before: Mapping[str, str] | None) -> None:
    """Date the files by the saved state, or drop a state that may not be used."""
    if not (profile / RECORD).exists():
        remove_state(profile)
        return
    try:
        if before is None:
            raise SourceIdentityError("source identity unavailable")
        saved = read_record(profile / RECORD)["ids"]
        if lint_settings(saved) != lint_settings(before):
            raise SourceIdentityError("lint settings changed")
        unchanged = date_sources(root, [profile], expected=before)
        gained = relint_crates_with_new_files(root, saved, before)
        if capture(root) != before:
            raise SourceIdentityError("source changed after dating")
        print(f"Files unchanged since main saved its state: {unchanged}", flush=True)
        print(f"Crates with new files, linted in full: {len(gained)}", flush=True)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"::warning::The saved lint state was not used ({type(error).__name__}).", flush=True)
        remove_state(profile)


def rejected(messages: Iterable[str]) -> bool:
    """Say whether the linter itself refused some source line."""
    for line in messages:
        try:
            message = json.loads(line).get("message")
        except (ValueError, AttributeError):
            continue
        if isinstance(message, dict) and message.get("level") == "error" and message.get("spans"):
            return True
    return False


def lint(root: Path, environment: Mapping[str, str], messages: IO[str]) -> int:
    profile = root / DEBUG
    before = capture(root)
    prepare(root, profile, before)
    environment = {**environment, "CARGO_INCREMENTAL": "1"}
    code = build_from_state(COMMAND, root, environment, messages).code
    if code != 0:
        messages.seek(0)
        if rejected(messages):
            return code
        print("::warning::Linting from saved state failed; linting again from nothing.", flush=True)
        remove_state(profile)
        messages.seek(0)
        messages.truncate()
        code = run(COMMAND, root, environment, messages).code
        if code != 0:
            return code
    # Without a first reading no state was used, and none can be saved from this run.
    if not record_verified(root, profile, before) and before is not None:
        print("::error::The source changed or could not be read while it was linted.", flush=True)
        remove_state(profile)
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True, help="where to write Cargo's messages")
    arguments = parser.parse_args(argv)
    # The checkout is compared before and after the run, so the messages stay
    # outside it until the run is over.
    with tempfile.TemporaryFile("w+", encoding="utf-8") as messages:
        code = lint(Path.cwd(), os.environ, messages)
        messages.seek(0)
        arguments.report.parent.mkdir(parents=True, exist_ok=True)
        with arguments.report.open("w", encoding="utf-8") as report:
            shutil.copyfileobj(messages, report)
    return code


if __name__ == "__main__":
    sys.exit(main())
