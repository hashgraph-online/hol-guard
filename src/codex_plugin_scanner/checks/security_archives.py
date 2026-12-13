"""Coverage for archive extensions excluded from static text checks."""

from __future__ import annotations

from pathlib import Path

from ..models import CheckResult, Finding, Severity
from ..path_support import resolves_within_root

ARCHIVE_EXTS = {".zip", ".tar", ".gz", ".7z", ".rar"}
BINARY_EXTS = {
    *ARCHIVE_EXTS,
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".wasm",
    ".pyc",
    ".so",
    ".dylib",
}


class ArchiveCoverage:
    """Count files omitted by extension without retaining names or opening archives."""

    def __init__(self) -> None:
        self.count = 0

    def checks(self) -> tuple[CheckResult, ...]:
        if not self.count:
            return ()
        message = f"{self.count} file(s) with archive extensions were excluded from text inspection."
        finding = Finding(
            rule_id="UNINSPECTED_PACKAGED_ARCHIVE",
            severity=Severity.INFO,
            category="Security",
            title="Archive contents were not inspected",
            description=message,
            remediation="Review the packaged files separately and compare them with the scanned source before use.",
        )
        return (
            CheckResult(
                name="Packaged archive coverage",
                passed=False,
                completed=False,
                points=0,
                max_points=0,
                message=message,
                findings=(finding,),
            ),
        )


def exclude_binary(
    root: Path, path: Path, archives: ArchiveCoverage | None, seen_archives: set[Path] | None = None
) -> bool:
    suffix = path.suffix.lower()
    if archives is not None and suffix in ARCHIVE_EXTS and resolves_within_root(root, path, require_exists=True):
        if seen_archives is not None:
            resolved = path.resolve(strict=True)
            if resolved in seen_archives:
                return True
            seen_archives.add(resolved)
        archives.count += 1
    return suffix in BINARY_EXTS
