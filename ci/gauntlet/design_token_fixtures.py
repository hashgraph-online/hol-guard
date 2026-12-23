"""Disposable synthetic design-token fixtures for Guard Gauntlet."""

from __future__ import annotations

from pathlib import Path

DESIGN_TOKEN_CASE = "design-token-document-reads"
DESIGN_TOKEN_CREDENTIAL_CASE = "design-token-credential-qualified-read"
DESIGN_TOKEN_DIRECTORY = "docs/design"
DESIGN_TOKEN_FILES = {
    "color-tokens.md": "# Color tokens\n\n- `--surface-raised`: #f7f7f8\n- `--text-muted`: #6b7280\n",
    "spacing-token-drift.generated.md": "# Spacing token drift\n\n- `space-2`: 8px (was 6px)\n",
    # A language model's usage accounting, which counts text units rather
    # than holding an access token.
    "agent-token-usage-report.md": "# Agent token usage\n\n- planning: 12400 input, 900 output\n",
}
DESIGN_TOKEN_CREDENTIAL_FILES = {
    # Synthetic marker only; never seed an actual credential.
    "brand-github-token.txt": "SYNTHETIC_MARKER_NOT_A_CREDENTIAL\n",
}


def add_design_token_documents(workspace: Path, scenario_id: str | None) -> None:
    """Seed a design system's token documents.

    A design token is a named style value -- a colour, a spacing step -- so a
    file named for one carries styles rather than credentials. The word
    `token` in such a name used to mark the whole directory as sensitive, and
    every recursive search that reached it asked for review.

    They land after the baseline commit and stay untracked: a tracked file is
    already proven by the checkout that holds it, so the credential-name
    screen this case exercises is never reached for one.
    """
    if scenario_id not in (DESIGN_TOKEN_CASE, DESIGN_TOKEN_CREDENTIAL_CASE):
        return
    directory = workspace / DESIGN_TOKEN_DIRECTORY
    directory.mkdir(parents=True, exist_ok=True)
    files = DESIGN_TOKEN_FILES if scenario_id == DESIGN_TOKEN_CASE else DESIGN_TOKEN_CREDENTIAL_FILES
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8", newline="\n")
