"""Decide when main may build its next compiler state from the last one.

Cargo names what it builds after a crate's dependencies and settings, not after
its source. If a state were carried on across a change of dependencies, it would
hold two builds of the same crate, the older one made from older source. The
record of file contents describes only the newer one, so a pull request that
takes the dependency change back could be handed the older build as up to date.
A state is therefore carried on only while the dependency files stay the same.

Files for removed code pile up as well, so each lane also starts over once in
every ten runs of the workflow. The run that saved the last state decides that,
not the number of the current run alone: a queued run can be replaced by a newer
one, and the lane then starts over in the next run that does take place.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from scripts.ci.source_ids import SourceIdentityError, file_ids, read_record

REFRESH = "HOL_GUARD_CI_STATE_REFRESH"
RUNS_PER_START = 10
DEPENDENCY_FILES = ("Cargo.toml", "Cargo.lock")


def refreshing(environment: Mapping[str, str]) -> bool:
    """Say whether this build makes main's next state. Pull requests never do."""
    return environment.get(REFRESH) == "true"


def starting_run(
    found: int | None, api: Callable[[str], Mapping[str, Any]], environment: Mapping[str, str]
) -> int | None:
    """Return the run whose state to start from, or None to build from nothing."""
    if found is None or not refreshing(environment):
        return found
    saved = int(api(f"actions/runs/{found}")["run_number"])
    if saved // RUNS_PER_START == int(environment["GITHUB_RUN_NUMBER"]) // RUNS_PER_START:
        return found
    return None


def dependency_files(ids: Mapping[str, str]) -> dict[str, str]:
    return {name: content for name, content in ids.items() if name.rpartition("/")[2] in DEPENDENCY_FILES}


def check_dependency_files(root: Path, record: Path, environment: Mapping[str, str]) -> None:
    """Refuse to carry on a state that was built with other dependencies."""
    if not refreshing(environment):
        return
    saved = dependency_files(read_record(record)["ids"])
    try:
        current = file_ids(root, [f":(glob)**/{name}" for name in DEPENDENCY_FILES])
    except subprocess.CalledProcessError as error:
        raise SourceIdentityError("source identity unavailable") from error
    if not saved or saved != dependency_files(current):
        raise SourceIdentityError("dependency files changed since the last state")
