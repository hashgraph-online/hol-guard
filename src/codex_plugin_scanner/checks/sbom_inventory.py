"""Check dependency inventory coverage without importing a publisher's trust claims."""

from __future__ import annotations

import json
from pathlib import Path

from ..models import CheckResult, Finding, Severity
from ..path_support import path_entry_exists, read_text_file_within_root

SBOM_CHECK = "Bundled dependency inventory"
_NAMES = ("bom.json", "sbom.json", "sbom.cdx.json", "sbom.spdx.json", "hol-plugin-release-sbom.cdx.json")
_LIMIT = 4096


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Ambiguous inventory")
    return result


def _reject_constant(_value: str) -> object:
    raise ValueError("Invalid JSON constant")


def _present(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value.strip().upper() not in {"NOASSERTION", "NONE"}


def _inventory(document: object) -> tuple[int, int]:
    if not isinstance(document, dict):
        raise ValueError
    cdx = document.get("bomFormat") == "CycloneDX" and document.get("specVersion") in ("1.5", "1.6", "1.7")
    spdx = document.get("spdxVersion") in ("SPDX-2.2", "SPDX-2.3")
    if cdx == spdx or (cdx and "spdxVersion" in document) or (spdx and "bomFormat" in document):
        raise ValueError
    entries = document.get("components" if cdx else "packages")
    if not isinstance(entries, list) or not entries or len(entries) > _LIMIT:
        raise ValueError
    rows: list[object] = list(entries)
    seen: set[str] = set()
    versioned = 0
    for row in rows:
        if not isinstance(row, dict) or not _present(row.get("name")):
            raise ValueError
        if cdx:
            children = row.get("components", [])
            if not _present(row.get("type")) or not isinstance(children, list) or len(rows) + len(children) > _LIMIT:
                raise ValueError
            rows.extend(children)
        key = "bom-ref" if cdx else "SPDXID"
        if not cdx or key in row:
            ref = row.get(key)
            if not isinstance(ref, str) or not ref.strip() or ref in seen:
                raise ValueError
            seen.add(ref)
        if _present(row.get("version" if cdx else "versionInfo")):
            versioned += 1
    return versioned, len(rows)


def check_sbom_inventory(root: Path) -> tuple[CheckResult, ...]:
    checks: list[CheckResult] = []
    for name in _NAMES:
        path = root / name
        if not path_entry_exists(path):
            continue
        try:
            text = read_text_file_within_root(root, path, max_bytes=1024 * 1024)
            document = json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
            count, total = _inventory(document)
            message = (
                f"{name} declares versions for {count} of {total} components. Source and signatures are unchecked."
            )
            complete = count == total
        except (ValueError, OSError, RuntimeError):
            message = f"Could not read a supported, unambiguous component inventory from {name}."
            complete = False
        findings = (
            ()
            if complete
            else (
                Finding(
                    "SBOM_INVENTORY_INCOMPLETE",
                    Severity.INFO,
                    "operational-security",
                    "Dependency inventory needs review",
                    message,
                    "Regenerate the inventory from the release lockfile with component versions and unique references.",
                    file_path=name,
                ),
            )
        )
        checks.append(CheckResult(SBOM_CHECK, complete, 0, 0, message, findings=findings, completed=complete))
    return tuple(checks)
