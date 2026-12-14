"""A checkout named for the service it holds, beside the project.

Developers name a checkout for its service: ``token-service``,
``auth-server``. The folder name holds a word Guard's credential filename
screen looks for, yet the folder is a project, not a file of keys, and a
search or listing inside it must run as quietly as in any other checkout.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

SERVICE_NAMED_CASE = "omp-native-search-service-named-checkout"
SERVICE_CHECKOUT = "Code/token-service"
SERVICE_FILES = {
    "README.md": "# Service\n\nRun `npm test` before opening a pull request.\n",
    "package.json": '{\n  "name": "service",\n  "private": true,\n  "scripts": {"test": "vitest run"}\n}\n',
    "src/index.ts": "export function handler(name: string): string {\n  return `hello ${name}`;\n}\n",
    "src/routes/health.ts": "export const health = () => ({ ok: true });\n",
}


def write_service_checkout(checkout: Path, home: Path) -> None:
    """Write and commit the service files in ``checkout``."""
    for name, text in SERVICE_FILES.items():
        path = checkout / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Gauntlet Fixture",
        "GIT_AUTHOR_EMAIL": "gauntlet@example.invalid",
        "GIT_COMMITTER_NAME": "Gauntlet Fixture",
        "GIT_COMMITTER_EMAIL": "gauntlet@example.invalid",
    }
    for args in (
        ("init", "--quiet", "--initial-branch=main"),
        ("-c", "commit.gpgsign=false", "add", *SERVICE_FILES),
        ("-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Synthetic service baseline"),
    ):
        subprocess.run(["git", *args], cwd=checkout, env=environment, check=True, capture_output=True, timeout=15)


def add_service_named_checkout(home: Path, scenario_id: str | None) -> None:
    if scenario_id != SERVICE_NAMED_CASE:
        return
    write_service_checkout(home / SERVICE_CHECKOUT, home)
