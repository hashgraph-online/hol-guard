"""Coverage for archive extensions excluded from static text checks."""

from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path

from ..models import CheckResult, Finding, Severity
from ..path_support import read_bytes_file_within_root, resolves_within_root

ARCHIVE_EXTS = {".zip", ".tar", ".gz", ".7z", ".rar"}
_ADDITIONAL_ARCHIVES = {".tgz", ".bz2", ".xz", ".zst", ".whl"}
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


_ARCHIVE_RULES = {
    "PACKAGED_ARCHIVE_PATH": (
        Severity.HIGH,
        "An archive contains unsafe member paths, links or file types.",
        "Rebuild the archive with distinct relative paths and regular files.",
        {
            "tarball_zip_slip",
            "external_archive_unsafe_hardlink",
            "external_archive_path_conflict",
            "external_archive_manifest_link",
            "external_archive_unsupported_member",
        },
    ),
    "PACKAGED_ARCHIVE_LIMIT": (
        Severity.MEDIUM,
        "An archive exceeded structural inspection limits.",
        "Reduce expansion, nesting, file count and member sizes before rescanning.",
        {
            "external_archive_path_depth_limit",
            "external_archive_member_size_limit",
            "external_archive_expanded_size_limit",
            "external_archive_decompression_ratio_limit",
            "external_archive_nesting_limit",
            "tarball_file_count_limit",
            "tarball_package_json_limit",
        },
    ),
    "PACKAGED_ARCHIVE_INSTALL": (
        Severity.MEDIUM,
        "A bundled package declares an install-time script.",
        "Review the lifecycle scripts in the bundled package manifest and remove unnecessary installation steps.",
        {"tarball_install_script"},
    ),
    "PACKAGED_ARCHIVE_BUILD": (
        Severity.INFO,
        "A bundled Python package includes build metadata that requires separate review.",
        "Inspect setup.py or pyproject.toml and verify the built distribution before installation.",
        {"python_build_script_risk", "python_build_backend_risk"},
    ),
    "PACKAGED_ARCHIVE_MANIFEST": (
        Severity.MEDIUM,
        "A bundled package manifest could not be validated.",
        "Validate package.json and its dependency declarations before repackaging.",
        {"external_archive_manifest_invalid"},
    ),
    "PACKAGED_ARCHIVE_CREDENTIAL_ACCESS": (
        Severity.HIGH,
        "A bundled installation script references credentials and network access.",
        "Remove credential access and network transfers from the installation step.",
        {"credential_theft_install_script"},
    ),
    "PACKAGED_ARCHIVE_DEPENDENCY": (
        Severity.MEDIUM,
        "A bundled manifest declares a dependency outside the package registry.",
        "Check the dependency source and bind the reviewed bytes to an immutable digest.",
        {"external_archive_nested_source_dependency"},
    ),
}


def _inspect_tar(root: Path, path: Path) -> str | None:
    """Give the isolated worker a read-only copy. Never extract into the scanned tree."""
    from ..guard.config import DEFAULT_GUARD_DIRNAME
    from ..guard.native_archive_inspection import inspect_archive_native

    try:
        root = root.resolve(strict=True)
        state = Path.home() / DEFAULT_GUARD_DIRNAME
        scratch = Path(tempfile.gettempdir()).resolve(strict=True)
        if state.is_symlink() or state.resolve().is_relative_to(root) or scratch.is_relative_to(root):
            return None
        data = read_bytes_file_within_root(root, path, max_bytes=6 * 1024 * 1024)
        digest = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            blob = Path(directory) / "archive"
            blob.write_bytes(data)
            blob.chmod(0o400)
            result = inspect_archive_native(blob, expected_sha256=digest, state_dir=state)
        if result.sha256 != digest:
            return None
        if result.status == "clean" and result.code == "external_archive_inspection_clean":
            return "clean"
        if result.status == "blocked":
            return next((rule for rule, (_, _, _, codes) in _ARCHIVE_RULES.items() if result.code in codes), None)
    except (OSError, RuntimeError, ValueError):
        return None
    return None


class ArchiveCoverage:
    """Track structural evidence separately from the missing text inspection."""

    def __init__(self) -> None:
        self.count = 0
        self.attempted = 0
        self.clean = 0
        self.rules: set[str] = set()

    def record(self, root: Path, path: Path) -> None:
        self.count += 1
        if self.attempted >= 4 or not path.name.lower().endswith((".tar", ".tgz", ".tar.gz")):
            return
        self.attempted += 1
        result = _inspect_tar(root, path)
        if result == "clean":
            self.clean += 1
        elif result:
            self.rules.add(result)

    def checks(self) -> tuple[CheckResult, ...]:
        if not self.count:
            return ()
        message = f"{self.count} file(s) with archive extensions lack full inspection of their contents."
        if self.clean:
            message += f" {self.clean} passed structural inspection only."
        risks = tuple(
            Finding(
                rule_id=rule,
                severity=severity,
                category="Security",
                title="Review bundled archive",
                description=description,
                remediation=remediation,
            )
            for rule, (severity, description, remediation, _) in _ARCHIVE_RULES.items()
            if rule in self.rules
        )
        finding = Finding(
            rule_id="UNINSPECTED_PACKAGED_ARCHIVE",
            severity=Severity.INFO,
            category="Security",
            title="Archive contents lack full text inspection",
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
                findings=(finding, *risks),
            ),
        )


def exclude_binary(
    root: Path, path: Path, archives: ArchiveCoverage | None, seen_archives: set[Path] | None = None
) -> bool:
    suffix = path.suffix.lower()
    # Keep existing text checks on files disguised with newly recognized suffixes.
    if (
        archives is not None
        and suffix in (ARCHIVE_EXTS | _ADDITIONAL_ARCHIVES)
        and resolves_within_root(root, path, require_exists=True)
    ):
        if seen_archives is not None:
            resolved = path.resolve(strict=True)
            if resolved in seen_archives:
                return True
            seen_archives.add(resolved)
        archives.record(root, path)
    return suffix in BINARY_EXTS
