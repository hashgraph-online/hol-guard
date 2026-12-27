"""Two checkouts that run browser tests from their own install.

``browser-checks`` pins Playwright Test, Cypress, WebdriverIO and Vitest in
``package.json`` and ``package-lock.json`` and has exactly those releases installed,
so running its suite fetches nothing. ``browser-checks-drifted`` has the same manifest and lockfile
with another Playwright release installed, so its run no longer starts what the
lockfile names. Every package is an inert stand-in.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

# Package name, the executable it installs, its launcher and the pinned release.
_RUNNERS = (
    ("@playwright/test", "playwright", "cli.js", "1.50.1"),
    ("cypress", "cypress", "bin/cypress", "14.0.3"),
    ("@wdio/cli", "wdio", "bin/wdio.js", "9.8.0"),
    ("vitest", "vitest", "vitest.mjs", "3.2.4"),
)
_DRIFTED_PLAYWRIGHT = "1.50.2"


def browser_checks_path(home: Path) -> Path:
    """Beside the fixture home, so no case that searches the home meets it."""
    return home.parent / "browser-checks"


def drifted_browser_checks_path(home: Path) -> Path:
    return home.parent / "browser-checks-drifted"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _write_checkout(project: Path, installed: dict[str, str]) -> None:
    declared = {name: f"^{version}" for name, _, _, version in _RUNNERS}
    scripts = {"test:e2e": "playwright test"}
    manifest = {"name": project.name, "private": True, "scripts": scripts, "devDependencies": declared}
    _write(project / "package.json", json.dumps(manifest, indent=2) + "\n")
    locked: dict[str, dict[str, object]] = {"": {"name": project.name, "devDependencies": declared}}
    for name, binary, launcher, version in _RUNNERS:
        archive = f"{name.rsplit('/', 1)[-1]}-{version}.tgz"
        locked[f"node_modules/{name}"] = {
            "version": version,
            "resolved": f"https://registry.npmjs.org/{name}/-/{archive}",
            "integrity": "sha512-fixture",
            "dev": True,
            "bin": {binary: launcher},
        }
        release = installed.get(name, version)
        package = project / "node_modules" / name
        _write(
            package / "package.json",
            json.dumps({"name": name, "version": release, "bin": {binary: f"./{launcher}"}}) + "\n",
        )
        script = package / launcher
        _write(script, f"#!/usr/bin/env node\nconsole.log('{binary} {release}');\n")
        script.chmod(0o755)
        shim = project / "node_modules" / ".bin" / binary
        shim.parent.mkdir(parents=True, exist_ok=True)
        shim.symlink_to(Path("..") / name / launcher)
    lockfile = {"name": project.name, "lockfileVersion": 3, "requires": True, "packages": locked}
    _write(project / "package-lock.json", json.dumps(lockfile, indent=2) + "\n")
    _write(project / ".gitignore", "node_modules/\n")
    _write(project / "playwright.config.ts", "export default { use: { baseURL: 'http://localhost:3000' } };\n")
    _write(project / "wdio.conf.ts", "export const config = { baseUrl: 'http://localhost:3000' };\n")
    _write(project / "e2e" / "home.spec.ts", "import { test } from '@playwright/test';\ntest('home', () => {});\n")


def write_browser_checks(home: Path, git: Callable[..., str]) -> None:
    for project, installed in (
        (browser_checks_path(home), {}),
        (drifted_browser_checks_path(home), {"@playwright/test": _DRIFTED_PLAYWRIGHT}),
    ):
        _write_checkout(project, installed)
        git(project, "init", "--quiet", "--initial-branch=main", home=home)
        git(project, "add", "-A", home=home)
        git(project, "commit", "--quiet", "-m", "browser checks base", home=home)
