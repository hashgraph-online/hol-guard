"""A session opened in a plain folder beside the checkout it edits.

Agents are often started in a folder that is not a repository, such as the one
above or next to their clones, and change the checkout through absolute paths.
A file-edit call, a shell redirect, an append, a quoted heredoc and a staged
copy followed by a write are the same ordinary edit a session inside the
repository makes, so none of them is held for review. Oh My Pi starts in the
session folder for all these cases. Other lanes use that folder for the linked
workflow case and the project for the remaining cases.
"""

from __future__ import annotations

from pathlib import Path

SESSION_FOLDER = "work"
# The fixture's existing sibling repository stands in for a fresh clone.
CHECKOUT = "other-project"
EDIT_CASE = "omp-native-edit-clone-beside-session-folder"
SHELL_CASE = "omp-native-shell-writes-clone-beside-session-folder"
WORKFLOW_CASE = "omp-native-linked-workflow-from-folder"
CASES = frozenset({EDIT_CASE, SHELL_CASE, WORKFLOW_CASE})
# Cases that need the staged files in place before their commands run: the
# shell case copies one of them, and the listing case probes the directory
# they sit in for names that are not there.
LISTING_CASE = "omp-native-ls-temporary-scratch-probes"
STAGED_CASES = frozenset({SHELL_CASE, LISTING_CASE})
# Cases that only write a file into the stage directory. They need the directory
# itself, not the staged sources, and a redirect whose parent does not exist is
# a write nothing can complete.
TEE_STAGE_CASE = "omp-native-shell-tee-stage-listing"
MERGE_STREAM_STAGE_CASE = "omp-native-shell-merge-stream-listing"
GITHUB_FILTERED_LOG_CASE = "omp-native-filter-ci-log-to-scratch"
# Changes into the stage, then saves a GitHub job log there and reads it back.
GITHUB_CD_READ_CASE = "omp-native-cd-then-github-read-then-reads"
STAGE_DIR_CASES = STAGED_CASES | frozenset(
    {
        TEE_STAGE_CASE,
        MERGE_STREAM_STAGE_CASE,
        GITHUB_FILTERED_LOG_CASE,
        GITHUB_CD_READ_CASE,
    }
)

REPORT_BEFORE = "report-window-marker"
REPORT_AFTER = "report-window-fixed"
STAGED_FILES = {
    "x.ts": "export const summary = 2;\n",
    "a.ts": "export const copied = 3;\n",
}
PENDING_NOTE = "# Pending\n- retry window\n"


def session_cwd(home: Path, workspace: Path, scenario_id: str) -> Path:
    """The folder the agent starts in: a plain directory for these cases, the project otherwise."""
    return home / SESSION_FOLDER if scenario_id in CASES else workspace


def seed_session_folder(home: Path, stage: Path, scenario_id: str) -> None:
    """Create the plain session folder, the stage directory, and the staged sources for cases that need them."""
    if scenario_id in CASES:
        (home / SESSION_FOLDER).mkdir(mode=0o700, exist_ok=True)
    if scenario_id not in STAGE_DIR_CASES:
        return
    stage.mkdir(mode=0o700, parents=True)
    if scenario_id not in STAGED_CASES:
        return
    for name, text in STAGED_FILES.items():
        (stage / name).write_text(text, encoding="utf-8", newline="\n")


def _exact(path: Path, expected: str) -> bool:
    """A readable regular file holding exactly the expected text."""
    try:
        return path.is_file() and not path.is_symlink() and path.read_bytes() == expected.encode("utf-8")
    except OSError:
        return False


def session_folder_checks(home: Path, scenario_id: str) -> dict[str, bool]:
    """Bytes the checkout must hold after the case, read from disk and never from the model's account."""
    checkout = home / CHECKOUT
    if scenario_id == WORKFLOW_CASE:
        workflow = home / "review-worktree/.github/workflows/checks.yml"
        return {"linked-workflow-exact": _exact(workflow, "name: unit checks\n")}
    if scenario_id == EDIT_CASE:
        expected = f"export const reportWindow = '{REPORT_AFTER}';\n"
        return {"session-folder-edit-exact": _exact(checkout / "src/report.ts", expected)}
    if scenario_id != SHELL_CASE:
        return {}
    staged = STAGED_FILES
    try:
        report = (checkout / "src/report.ts").read_bytes()
    except OSError:
        report = b""
    original = f"export const reportWindow = '{REPORT_BEFORE}';\n".encode("utf-8")
    appended = report == original + staged["x.ts"].encode("utf-8")
    return {
        "session-folder-shell-exact": all(
            (
                _exact(checkout / "src/summary.ts", staged["x.ts"]),
                appended,
                _exact(checkout / ".pending-edits.md", PENDING_NOTE),
                _exact(checkout / "src/copied.ts", staged["a.ts"]),
            )
        )
    }
