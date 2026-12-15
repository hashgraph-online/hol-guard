"""Read npm dependency lifecycle declarations from a bounded lockfile."""

from __future__ import annotations

import json
from pathlib import Path

from ..models import CheckResult, Finding, Severity
from ..path_support import path_entry_exists, read_text_file_within_root

NPM_DEPENDENCY_SCRIPT_CHECK = "npm dependency install script declarations"
NPM_LOCKFILES = ("npm-shrinkwrap.json", "package-lock.json")


def check_npm_dependency_scripts(plugin_dir: Path) -> CheckResult:
    lockfile = next((plugin_dir / name for name in NPM_LOCKFILES if path_entry_exists(plugin_dir / name)), None)
    if lockfile is None:
        return CheckResult(NPM_DEPENDENCY_SCRIPT_CHECK, True, 0, 0, "No npm lockfile found.", applicable=False)

    try:
        document: object = json.loads(read_text_file_within_root(plugin_dir, lockfile))
    except (ValueError, OSError, RecursionError):
        document = None
    version: object = document.get("lockfileVersion") if isinstance(document, dict) else None
    packages: object = document.get("packages") if isinstance(document, dict) else None
    if not isinstance(version, int) or version not in (2, 3) or not isinstance(packages, dict):
        return CheckResult(
            name=NPM_DEPENDENCY_SCRIPT_CHECK,
            passed=False,
            points=0,
            max_points=0,
            message="Could not inspect npm lockfile package metadata.",
            completed=False,
        )

    count = 0
    completed = True
    for location, entry in packages.items():
        if not location:
            continue
        marker: object = entry.get("hasInstallScript", False) if isinstance(entry, dict) else None
        if not isinstance(marker, bool):
            completed = False
        elif marker:
            count += 1

    findings = ()
    message = "The npm lockfile contains no dependency entries marked with install scripts."
    if count:
        message = f"The npm lockfile marks {count} dependency package entries as having install scripts."
        findings = (
            Finding(
                rule_id="NPM_DEPENDENCY_INSTALL_SCRIPTS",
                severity=Severity.INFO,
                category="operational-security",
                title="npm lockfile declares dependency install scripts",
                description=message,
                remediation="Review the install scripts in the resolved packages before allowing them to run.",
                file_path=lockfile.name,
            ),
        )
    if not completed:
        message = "Some npm lockfile package metadata could not be inspected."
    return CheckResult(NPM_DEPENDENCY_SCRIPT_CHECK, completed, 0, 0, message, findings=findings, completed=completed)
