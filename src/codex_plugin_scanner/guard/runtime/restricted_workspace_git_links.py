"""Have the native runtime check Git's data around a sandboxed step."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

from ..native_restricted_pytest import restricted_native
from .restricted_pytest_model import PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, RestrictedPytestError

_UNFINISHED = (
    "HOL Guard could not finish checking Git's data for links this command may have left there. "
    "The command's own result is unchanged. "
)
UNCHECKED = (
    f"{_UNFINISHED}The next sandboxed command in this repository checks again; until then, "
    "check Git's data before running Git here."
)
# With no Guard home there is no note for a later command to find.
UNCHECKED_AND_FORGOTTEN = f"{_UNFINISHED}Check Git's data before running Git here."


class GitDataWatch:
    """Whether Git's data could be checked after each sandboxed step."""

    def __init__(self) -> None:
        self.unchecked = False

    def require(self) -> None:
        """Stop before Guard starts Git outside the sandbox on data it could not check."""
        if self.unchecked:
            raise RestrictedPytestError(
                PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
                "The first part of this command ran. The Git steps after it did not run, because HOL Guard "
                "could not finish checking Git's data first.",
            )


@contextmanager
def _spare_home() -> Iterator[Path]:
    """Yield a temporary Guard home; it stays when the check moved something into it."""
    spare = Path(tempfile.mkdtemp(prefix="hol-guard-git-check-")).resolve()
    try:
        yield spare
    finally:
        if not (spare / "quarantined-git-links").exists():
            shutil.rmtree(spare, ignore_errors=True)


@contextmanager
def watched_git_data(
    watch: GitDataWatch,
    plan: Mapping[str, object],
    *,
    workspace: Path,
    guard_home: Path | None,
    new_repositories: bool = False,
) -> Iterator[dict[str, object]]:
    """Yield the profile fields that mark the box, and check Git's data after it.

    A link that arrived in Git's data while the box ran is moved out by the
    native check, which says how to put it back. A check that cannot finish is
    reported and never replaces the command's own result. With
    ``new_repositories`` the check also moves out a repository that was not
    there before and holds a hook or a setting that may start a program.
    """
    with _spare_home() as spare:
        # A caller with no Guard home still gets the check for this run.
        home = guard_home if guard_home is not None else spare
        begun = restricted_native(
            "git_data_links_begin",
            {
                "guard_home": home,
                "workspace": workspace,
                "linked_git": plan["linked_git"],
                "owner": os.getpid(),
                **({"new_repositories": True} if new_repositories else {}),
            },
            dict,
        )
        _say(begun)
        marks = {key: begun[name] for key, name in (("box_marker", "marker"), ("box_sentinel", "sentinel"))}
        try:
            yield {key: value for key, value in marks.items() if value is not None}
        finally:
            try:
                ended = restricted_native(
                    "git_data_links_settle",
                    {
                        "guard_home": home,
                        "record": begun["record"],
                        "marker": begun["marker"],
                        "sentinel": begun["sentinel"],
                    },
                    dict,
                )
            except RestrictedPytestError as error:
                # Its own words when the check ran; a lost answer names only a launch.
                said = str(error)
                watch.unchecked = True
                if guard_home is None:
                    said = UNCHECKED_AND_FORGOTTEN
                elif not said.startswith("HOL Guard could not finish"):
                    said = UNCHECKED
                ended = {"notes": [said]}
            _say(ended)


def _say(reply: Mapping[str, object]) -> None:
    notes = reply.get("notes")
    for note in notes if isinstance(notes, list) else []:
        sys.stderr.write(f"\n[HOL Guard] {note}\n")
