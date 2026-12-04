"""A long Markdown plan for the Guard Gauntlet output scan."""

from __future__ import annotations

from pathlib import Path

PLAN_DOCUMENT_CASE = "omp-native-cat-long-plan-with-settings-in-code-spans"
PLAN_DOCUMENT_FILE = "docs/release-lane-plan.md"


def _plan_text() -> str:
    lines = [
        "# Release lane plan",
        "",
        "## Checklist",
        "- [ ] Check that `PYPI_TOKEN: ${{ secrets.PYPI_TOKEN }}` in the publish workflow "
        "still names the repository setting.",
    ]
    for step in range(1, 41):
        lines.append(
            f"- [ ] Step {step}: run the lane for batch {step}, copy the summary into the board, "
            "and note any case that needs a second run."
        )
        if step == 20:
            lines.append("- [ ] The setup wizard prints `Password: none.` on a fresh machine; record the screen.")
    return "\n".join(lines) + "\n"


PLAN_DOCUMENT_TEXT = _plan_text()


def add_plan_document(workspace: Path, scenario_id: str | None) -> None:
    """Seed a Markdown plan longer than 4 KiB with settings quoted in code spans.

    A tool result carries a file it prints or writes as one JSON string, with
    an escaped break between the file's lines, so the output scan used to read
    the whole plan as one line. Past 4 KiB it stopped cutting a code span
    where the span closed, and `PYPI_TOKEN: ${{ secrets.PYPI_TOKEN }}` took
    the prose after it as its value.
    """
    if scenario_id != PLAN_DOCUMENT_CASE:
        return
    target = workspace / PLAN_DOCUMENT_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(PLAN_DOCUMENT_TEXT, encoding="utf-8", newline="\n")
