"""The origin remote a realistic fixture checkout carries for the cases that read one."""

from __future__ import annotations

import subprocess
from pathlib import Path

from .isolated_account import PUSH_CASE, PUSH_ORIGIN

INSTEAD_OF_CASE = "omp-native-git-global-instead-of"
# Asks which remote URLs the checkout has configured, so its checkout has one: with no
# remote, `git config --get-regexp` answers with exit 1 and the case fails as a tool error.
REMOTE_URLS_CASE = "omp-native-git-config-regexp-remote-urls"
REMOTE_URLS_ORIGIN = "https://git.example.test/acme/app.git"
# Posts a comment with `gh api repos/example-org/app-portal/...`. Guard lets a gh write
# that names a repository through only when that repository is the checkout's own origin,
# as the benign gate's `org_app` checkout has; with no origin the post is held for review.
GH_BODY_FILE_CASE = "omp-native-gh-body-file-in-shared-tmp"
GH_BODY_FILE_ORIGIN = "https://github.com/example-org/app-portal.git"
# Fetches and lists that origin through output filters. Guard proves the origin is a GitHub
# repository before it lets either run.
REFRESH_FILTERED_CASE = "omp-native-git-origin-refresh-filtered"
# The global `insteadOf` rewrite matches the short `acme:` spelling of this origin.
CHECKOUT_ORIGINS = {
    INSTEAD_OF_CASE: "acme:app.git",
    REMOTE_URLS_CASE: REMOTE_URLS_ORIGIN,
    GH_BODY_FILE_CASE: GH_BODY_FILE_ORIGIN,
    REFRESH_FILTERED_CASE: GH_BODY_FILE_ORIGIN,
    # The isolated-account lane serves this origin from a local GitHub stand-in.
    PUSH_CASE: PUSH_ORIGIN,
}


def add_checkout_origin(main: Path, environment: dict[str, str], scenario_id: str | None) -> None:
    """Give the main checkout the origin its scenario reads; other scenarios get none."""
    origin = CHECKOUT_ORIGINS.get(scenario_id or "")
    if origin is None:
        return
    subprocess.run(
        ["git", "-C", str(main), "remote", "add", "origin", origin],
        env=environment,
        check=True,
        capture_output=True,
        timeout=15,
    )
