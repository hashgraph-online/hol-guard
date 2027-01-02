"""Security checks (20 points)."""

from __future__ import annotations

import json
import os
import re
import stat
import time
from pathlib import Path
from urllib.parse import urlparse

from ..ecosystems.mcp import is_registry_mcp_manifest
from ..models import CheckResult, Finding, Severity
from ..path_support import (
    LICENSE_FILENAMES,
    SECURITY_SCAN_EXCLUDED_DIRS,
    path_entry_exists,
    read_text_file_within_root,
    resolves_within_root,
)
from .mcp_credential_paths import check_mcp_credential_paths
from .security_approval_legacy import _has_risky_approval_default
from .security_archives import ArchiveCoverage, exclude_binary
from .security_binaries import UninspectedBinary, inspect_packaged_binary, uninspected_binary_check
from .security_credential_legacy import _first_hardcoded_secret_line as _legacy_first_secret_line
from .security_credential_legacy import _is_bracketed_placeholder_text as _is_bracketed_placeholder_text
from .security_credential_legacy import _should_skip_secret_match as _should_skip_secret_match
from .security_failures import ScanBudgetExceededError as ScanBudgetExceededError
from .security_failures import ScanInputUnreadableError, unreadable_scan_input_failure
from .security_mcp_transport import check_mcp_transport_urls
from .security_python_reads import _coverage_limit, python_credential_reads
from .security_scan_batch import FileObservation, OrderedScan
from .security_secret_patterns import (
    SecretPattern as SecretPattern,
)
from .security_secret_patterns import (
    _field_name_map_spans as _field_name_map_spans,
)
from .security_shell_reads import ShellCredentialRead, _runtime_credential_findings, _shell_credential_reads
from .security_test_values import (
    TEST_FILE_RE as TEST_FILE_RE,
)
from .security_transport import select as select_security_runtime
from .security_wire import SecurityProjectionError

MAX_SCAN_ENTRIES = 200_000
MAX_SCAN_FILES = 50_000
MAX_SCAN_FILE_BYTES = 16 * 1024 * 1024
MAX_SCAN_TOTAL_BYTES = 512 * 1024 * 1024
MAX_SECRET_MATCHES_PER_FILE = 10_000
MAX_SCAN_DEPTH = 64
MAX_UNINSPECTED_BINARIES = 64

DANGEROUS_MCP_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"rm\s+-rf"),
    re.compile(r"\bsudo\b"),
    re.compile(r"curl\b.*\|\s*(ba)?sh"),
    re.compile(r"wget\b.*\|\s*(ba)?sh"),
    re.compile(r"bash\s+-c"),
    re.compile(r"\beval\b"),
    re.compile(r"\bexec\b"),
    re.compile(r"powershell\s+-c", re.I),
    re.compile(r"cmd\s*/c", re.I),
]

APACHE_LICENSE_VERSION_RE = re.compile(r"apache\s+license\s*,?\s*version\s+2\.0", re.I)
LICENSE_URL_RE = re.compile(r"https?://[^\s<>()\"']+")


def _raise_walk_error(error: OSError) -> None:
    reason = error.strerror or type(error).__name__
    raise ScanInputUnreadableError(f"filesystem traversal failed: {reason}") from error


def _scan_all_files(
    plugin_dir: Path,
    files: tuple[Path, ...] | None = None,
    uninspected: list[UninspectedBinary] | None = None,
    archives: ArchiveCoverage | None = None,
) -> list[Path]:
    """Recursively find all files, skipping excluded dirs.

    A file over the size limit fails the scan unless ``uninspected`` is given and its
    headers show a packaged executable; that file is then recorded there, left out of
    the result, and never read.
    """
    if files is not None:
        discovered = []
        seen_archives: set[Path] = set()
        try:
            for path in files:
                metadata = path.lstat()
                if not stat.S_ISREG(metadata.st_mode):
                    continue
                if not exclude_binary(plugin_dir, path, archives, seen_archives) and resolves_within_root(
                    plugin_dir, path, require_exists=True
                ):
                    discovered.append(path.resolve(strict=True))
        except OSError as error:
            reason = error.strerror or type(error).__name__
            raise ScanInputUnreadableError(f"explicit scan input unavailable: {reason}") from error
    else:
        discovered = []
        entries_seen = 0
        try:
            resolved_root = plugin_dir.resolve(strict=True)
        except OSError as error:
            reason = error.strerror or type(error).__name__
            raise ScanInputUnreadableError(f"plugin directory unavailable: {reason}") from error
        for root, dirs, names in os.walk(
            resolved_root,
            topdown=True,
            onerror=_raise_walk_error,
            followlinks=False,
        ):
            current = Path(root)
            depth = len(current.relative_to(resolved_root).parts)
            if depth > MAX_SCAN_DEPTH:
                raise ScanBudgetExceededError(f"directory depth exceeded {MAX_SCAN_DEPTH}")
            dirs[:] = sorted(
                name for name in dirs if name not in SECURITY_SCAN_EXCLUDED_DIRS and not (current / name).is_symlink()
            )
            entries_seen += len(dirs) + len(names)
            if entries_seen > MAX_SCAN_ENTRIES:
                raise ScanBudgetExceededError(f"filesystem entries exceeded {MAX_SCAN_ENTRIES}")
            for name in sorted(names):
                path = current / name
                if path.is_symlink() or not path.is_file() or exclude_binary(resolved_root, path, archives):
                    continue
                if not resolves_within_root(resolved_root, path, require_exists=True):
                    continue
                discovered.append(path)

    if len(discovered) > MAX_SCAN_FILES:
        raise ScanBudgetExceededError(f"scannable files exceeded {MAX_SCAN_FILES}")
    total_bytes = 0
    scannable = []
    for path in discovered:
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_SCAN_FILE_BYTES:
            binary = inspect_packaged_binary(path) if uninspected is not None else None
            if uninspected is None or binary is None:
                raise ScanBudgetExceededError(f"{path.name} exceeded {MAX_SCAN_FILE_BYTES} bytes")
            if len(uninspected) >= MAX_UNINSPECTED_BINARIES:
                raise ScanBudgetExceededError(f"packaged binaries exceeded {MAX_UNINSPECTED_BINARIES}")
            uninspected.append(UninspectedBinary(path=path, size=size, binary=binary))
            continue
        total_bytes += size
        if total_bytes > MAX_SCAN_TOTAL_BYTES:
            raise ScanBudgetExceededError(f"aggregate input exceeded {MAX_SCAN_TOTAL_BYTES} bytes")
        scannable.append(path)
    return scannable


def _first_hardcoded_secret_line(
    relative_path: Path, content: str, *, shell_reads: tuple[ShellCredentialRead, ...] | None = None
) -> int | None:
    return _legacy_first_secret_line(
        relative_path, content, shell_reads=shell_reads, max_matches=MAX_SECRET_MATCHES_PER_FILE
    )


def _has_canonical_apache_license_reference(content: str) -> bool:
    for candidate in LICENSE_URL_RE.findall(content):
        parsed = urlparse(candidate.rstrip(".,;:"))
        hostname = (parsed.hostname or "").lower()
        path = parsed.path.rstrip("/")
        if hostname == "www.apache.org" and path == "/licenses/LICENSE-2.0":
            return True
    return False


def _resource_budget_failure(name: str, *, max_points: int, reason: str) -> CheckResult:
    return CheckResult(
        name=name,
        passed=False,
        points=0,
        max_points=max_points,
        message=f"Security analysis incomplete: {reason}.",
        completed=False,
        findings=(
            Finding(
                rule_id="SCAN_RESOURCE_BUDGET_EXCEEDED",
                severity=Severity.MEDIUM,
                category="security",
                title="Security scan resource budget exceeded",
                description=f"The scanner stopped before complete analysis because {reason}.",
                remediation="Reduce generated or vendored scan input, or scan the intended plugin directory directly.",
            ),
        ),
    )


def check_security_md(plugin_dir: Path) -> CheckResult:
    exists = (plugin_dir / "SECURITY.md").exists()
    return CheckResult(
        name="SECURITY.md found",
        passed=exists,
        points=3 if exists else 0,
        max_points=3,
        message="SECURITY.md found" if exists else "SECURITY.md not found",
        findings=()
        if exists
        else (
            Finding(
                rule_id="SECURITY_MD_MISSING",
                severity=Severity.LOW,
                category="security",
                title="SECURITY.md is missing",
                description=(
                    "Plugins should publish a SECURITY.md file for responsible disclosure and support guidance."
                ),
                remediation="Add a SECURITY.md file with reporting guidance and supported versions.",
                file_path="SECURITY.md",
            ),
        ),
    )


def check_license(plugin_dir: Path) -> CheckResult:
    lp: Path | None = None
    for filename in LICENSE_FILENAMES:
        candidate = plugin_dir / filename
        if path_entry_exists(candidate):
            lp = candidate
            break
    if lp is None:
        return CheckResult(
            name="LICENSE found",
            passed=False,
            points=0,
            max_points=3,
            message="LICENSE file not found",
            findings=(
                Finding(
                    rule_id="LICENSE_MISSING",
                    severity=Severity.LOW,
                    category="security",
                    title="LICENSE file is missing",
                    description="Plugins should ship a LICENSE file so consumers can review usage rights.",
                    remediation="Add a LICENSE or LICENSE.md file that matches the manifest license metadata.",
                    file_path="LICENSE",
                ),
            ),
        )
    try:
        content = read_text_file_within_root(
            plugin_dir.resolve(strict=True),
            lp,
            max_bytes=MAX_SCAN_FILE_BYTES,
            errors="ignore",
        )
        if "apache" in content.lower() and (
            APACHE_LICENSE_VERSION_RE.search(content) or _has_canonical_apache_license_reference(content)
        ):
            return CheckResult(
                name="LICENSE found", passed=True, points=3, max_points=3, message="LICENSE found (Apache-2.0)"
            )
        if "MIT" in content and "Permission is hereby granted" in content:
            return CheckResult(name="LICENSE found", passed=True, points=3, max_points=3, message="LICENSE found (MIT)")
        return CheckResult(name="LICENSE found", passed=True, points=3, max_points=3, message="LICENSE found")
    except OSError:
        return CheckResult(
            name="LICENSE found",
            passed=False,
            points=0,
            max_points=3,
            message="LICENSE exists but could not be read",
            completed=False,
        )


def _consume_security_file(
    observation: FileObservation,
    receipt,
    findings: list[tuple[str, int]],
    runtime_findings: list[Finding],
) -> None:
    relative_path, content = observation.path, observation.text
    if receipt is None:
        shell_reads = _shell_credential_reads(relative_path, content)
        python_reads = python_credential_reads(relative_path, content)
        if len(shell_reads) + len(python_reads) > MAX_SECRET_MATCHES_PER_FILE:
            raise ScanBudgetExceededError(f"runtime reads exceeded {MAX_SECRET_MATCHES_PER_FILE} in {relative_path}")
        runtime_findings.extend(_runtime_credential_findings(relative_path, content, shell_reads))
        runtime_findings.extend(python_reads)
        line_number = _first_hardcoded_secret_line(relative_path, content, shell_reads=shell_reads)
    else:
        if receipt["runtime_budget"]:
            raise ScanBudgetExceededError(f"runtime reads exceeded {MAX_SECRET_MATCHES_PER_FILE} in {relative_path}")
        starts = [0, *(match.end() for match in re.finditer("\n", content))]
        reads = tuple(
            ShellCredentialRead((starts[row["line"] - 1], starts[row["line"] - 1]), row["kind"], True)
            for row in receipt["shell_findings"]
        )
        runtime_findings.extend(_runtime_credential_findings(relative_path, content, reads))
        runtime_findings.extend(
            Finding(
                rule_id="RUNTIME_CREDENTIAL_ACCESS",
                severity=Severity.LOW,
                category="security",
                title="Runtime credential access",
                description="Python reads an environment variable named like a credential. Its value is unknown.",
                remediation="Check where the value goes. Keep credentials out of exports, logs and responses.",
                file_path=relative_path.as_posix(),
                line_number=line,
            )
            for line in receipt["python_lines"]
        )
        if receipt["python_incomplete"]:
            reason = {
                "size_limit": "This file exceeds the source size limit for Python credential read analysis.",
                "parse_or_fact_limit": "The scanner could not parse this Python file for credential reads.",
                "parsed": "The scanner reached its limit for analyzing calls in this file.",
            }[receipt["python_state"]]
            runtime_findings.append(_coverage_limit(relative_path, reason))
        if receipt["literal_budget"]:
            raise ScanBudgetExceededError(f"secret matches exceeded {MAX_SECRET_MATCHES_PER_FILE} in {relative_path}")
        line_number = receipt["literal"]
    if line_number is not None:
        findings.append((relative_path.as_posix(), line_number))


def _check_no_hardcoded_secrets(
    plugin_dir: Path,
    files: tuple[Path, ...] | None,
    runtime_findings: list[Finding],
    uninspected: list[UninspectedBinary],
    archives: ArchiveCoverage | None = None,
) -> CheckResult:
    findings: list[tuple[str, int]] = []
    resolved_plugin_dir = plugin_dir.resolve()
    try:
        scan = OrderedScan(
            select_security_runtime(deadline=time.monotonic() + 10.0), max_matches=MAX_SECRET_MATCHES_PER_FILE
        )
        for fpath in _scan_all_files(resolved_plugin_dir, files, uninspected, archives):
            relative_path = fpath.relative_to(resolved_plugin_dir)
            try:
                content = read_text_file_within_root(
                    resolved_plugin_dir,
                    fpath,
                    max_bytes=MAX_SCAN_FILE_BYTES,
                    errors="ignore",
                )
            except (OSError, UnicodeError):
                for observation, receipt in scan.flush():
                    _consume_security_file(observation, receipt, findings, runtime_findings)
                return unreadable_scan_input_failure(
                    "No hardcoded secrets", max_points=7, path=relative_path.as_posix()
                )
            try:
                completed = scan.push(FileObservation(relative_path, content))
            except SecurityProjectionError:
                for observation, receipt in scan.flush():
                    _consume_security_file(observation, receipt, findings, runtime_findings)
                raise
            for observation, receipt in completed:
                _consume_security_file(observation, receipt, findings, runtime_findings)
        for observation, receipt in scan.flush():
            _consume_security_file(observation, receipt, findings, runtime_findings)
    except SecurityProjectionError:
        return unreadable_scan_input_failure(
            "No hardcoded secrets", max_points=7, reason="native static scanner unavailable"
        )
    except ScanInputUnreadableError as exc:
        return unreadable_scan_input_failure(
            "No hardcoded secrets",
            max_points=7,
            reason=str(exc),
        )
    except ScanBudgetExceededError as exc:
        return _resource_budget_failure("No hardcoded secrets", max_points=7, reason=str(exc))
    if not findings:
        return CheckResult(
            name="No hardcoded secrets",
            passed=True,
            points=7,
            max_points=7,
            message="No hardcoded secrets detected"
            + (f" (excluding {len(uninspected)} uninspected packaged executable(s))" if uninspected else ""),
        )
    shown = [path for path, _line_number in findings[:5]]
    suffix = f" and {len(findings) - 5} more" if len(findings) > 5 else ""
    return CheckResult(
        name="No hardcoded secrets",
        passed=False,
        points=0,
        max_points=7,
        message=f"Hardcoded secrets found in: {', '.join(shown)}{suffix}",
        findings=tuple(
            Finding(
                rule_id="HARDCODED_SECRET",
                severity=Severity.HIGH,
                category="security",
                title="Hardcoded secret detected",
                description=f"Potential secret material was detected in {path}.",
                remediation="Remove the secret from source control and load it securely at runtime.",
                file_path=path,
                line_number=line_number,
            )
            for path, line_number in findings
        ),
    )


def check_credential_access(
    plugin_dir: Path,
    files: tuple[Path, ...] | None = None,
    *,
    uninspected: list[UninspectedBinary] | None = None,
    archives: ArchiveCoverage | None = None,
) -> tuple[CheckResult, CheckResult]:
    """Scan once and keep literal scoring separate from advisory capabilities."""
    runtime_findings: list[Finding] = []
    skipped = uninspected if uninspected is not None else []
    literal_check = _check_no_hardcoded_secrets(plugin_dir, files, runtime_findings, skipped, archives)
    complete = all(finding.rule_id == "HARDCODED_SECRET" for finding in literal_check.findings)
    if not complete:
        skipped.clear()
    message = (
        "Runtime credential access requires review"
        if runtime_findings
        else "No supported runtime credential-access pattern detected; other access is not ruled out"
    )
    return literal_check, CheckResult(
        name="Runtime credential access",
        passed=complete,
        points=0,
        max_points=0,
        message=message if complete else f"Runtime credential review incomplete: {literal_check.message}",
        findings=tuple(runtime_findings),
        completed=complete,
    )


def check_no_hardcoded_secrets(plugin_dir: Path, files: tuple[Path, ...] | None = None) -> CheckResult:
    return check_credential_access(plugin_dir, files)[0]


def _mcp_config_display_path(plugin_dir: Path, mcp_path: Path) -> str:
    absolute_path = mcp_path.absolute()
    root = plugin_dir.absolute()
    return absolute_path.relative_to(root).as_posix() if absolute_path.is_relative_to(root) else mcp_path.name


def check_no_dangerous_mcp(plugin_dir: Path, mcp_config_path: Path | None = None) -> CheckResult:
    mcp_path = mcp_config_path or plugin_dir / ".mcp.json"
    config_name = mcp_path.name
    if not path_entry_exists(mcp_path):
        return CheckResult(
            name="No dangerous MCP commands",
            passed=True,
            points=0,
            max_points=0,
            message=f"No {config_name} found, skipping check",
            applicable=False,
        )
    try:
        content = read_text_file_within_root(
            plugin_dir.resolve(strict=True),
            mcp_path,
            max_bytes=MAX_SCAN_FILE_BYTES,
        )
    except (OSError, UnicodeError):
        return CheckResult(
            name="No dangerous MCP commands",
            passed=False,
            points=0,
            max_points=4,
            message=f"Could not safely read {config_name}",
            findings=(
                Finding(
                    rule_id="MCP_CONFIG_UNREADABLE",
                    severity=Severity.MEDIUM,
                    category="security",
                    title="MCP configuration could not be safely read",
                    description="The MCP configuration is not a bounded regular file inside the plugin.",
                    remediation=f"Keep {config_name} as a regular file inside the repository.",
                    file_path=_mcp_config_display_path(plugin_dir, mcp_path),
                ),
            ),
        )
    found: list[str] = []
    for pattern in DANGEROUS_MCP_PATTERNS:
        if pattern.search(content):
            found.append(pattern.pattern)
    if not found:
        return CheckResult(
            name="No dangerous MCP commands",
            passed=True,
            points=4,
            max_points=4,
            message=f"No dangerous commands found in {config_name}",
        )
    return CheckResult(
        name="No dangerous MCP commands",
        passed=False,
        points=0,
        max_points=4,
        message=f"Dangerous patterns in {config_name}: {', '.join(found)}",
        findings=tuple(
            Finding(
                rule_id="DANGEROUS_MCP_COMMAND",
                severity=Severity.HIGH,
                category="security",
                title="Dangerous MCP command pattern detected",
                description=f'The MCP configuration matches the risky pattern "{pattern}".',
                remediation="Remove destructive commands and require explicit user approval before high-risk actions.",
                file_path=_mcp_config_display_path(plugin_dir, mcp_path),
            )
            for pattern in found
        ),
    )


IGNORED_MCP_URL_CONTEXT = {"metadata", "description", "homepage", "website", "docs", "documentation"}
MCP_URL_KEYS = {"url", "endpoint", "server_url"}


def _collect_mcp_urls(node: object, urls: list[str], path: tuple[str, ...] = ()) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            lowered_key = key.lower()
            next_path = (*path, lowered_key)
            if lowered_key in IGNORED_MCP_URL_CONTEXT:
                continue
            if isinstance(value, str) and lowered_key in MCP_URL_KEYS:
                urls.append(value)
                continue
            if isinstance(value, (dict, list)):
                _collect_mcp_urls(value, urls, next_path)
        return
    if isinstance(node, list):
        for item in node:
            _collect_mcp_urls(item, urls, path)


def _extract_mcp_urls(payload: object, *, registry: bool = False) -> list[str]:
    if registry and isinstance(payload, dict) and is_registry_mcp_manifest(payload):
        remote_entries = payload.get("remotes")
        remotes = (
            [
                url
                for remote in remote_entries
                if isinstance(remote, dict) and isinstance(url := remote.get("url"), str) and url
            ]
            if isinstance(remote_entries, list)
            else []
        )
        package_entries = payload.get("packages")
        package_urls = (
            [
                url
                for package in package_entries
                if isinstance(package, dict)
                for transport in [package.get("transport")]
                if isinstance(transport, dict) and isinstance(url := transport.get("url"), str) and url
            ]
            if isinstance(package_entries, list)
            else []
        )
        generic_urls = [value for key in MCP_URL_KEYS if isinstance(value := payload.get(key), str) and value]
        return list(dict.fromkeys([*remotes, *package_urls, *generic_urls]))
    urls: list[str] = []
    if isinstance(payload, dict):
        targeted = False
        for key in ("mcpServers", "servers"):
            value = payload.get(key)
            if isinstance(value, (dict, list)):
                targeted = True
                _collect_mcp_urls(value, urls, (key.lower(),))
        if targeted:
            return urls
    _collect_mcp_urls(payload, urls)
    return urls


def check_mcp_transport_security(plugin_dir: Path, mcp_config_path: Path | None = None) -> CheckResult:
    mcp_path = mcp_config_path or plugin_dir / ".mcp.json"
    config_name = mcp_path.name
    if not path_entry_exists(mcp_path):
        return CheckResult(
            name="MCP remote transports are hardened",
            passed=True,
            points=0,
            max_points=0,
            message=f"No {config_name} found, skipping transport hardening checks.",
            applicable=False,
        )

    try:
        payload = json.loads(
            read_text_file_within_root(
                plugin_dir.resolve(strict=True),
                mcp_path,
                max_bytes=MAX_SCAN_FILE_BYTES,
            )
        )
    except (OSError, UnicodeError, ValueError, RecursionError):
        return CheckResult(
            name="MCP remote transports are hardened",
            passed=False,
            points=0,
            max_points=4,
            message=f"Could not parse {config_name} for transport URLs.",
            findings=(
                Finding(
                    rule_id="MCP_CONFIG_INVALID_JSON",
                    severity=Severity.MEDIUM,
                    category="security",
                    title="MCP configuration is not valid JSON",
                    description=f"The {config_name} file exists but could not be parsed.",
                    remediation=f"Fix the {config_name} syntax so transport settings can be validated.",
                    file_path=_mcp_config_display_path(plugin_dir, mcp_path),
                ),
            ),
        )

    urls = _extract_mcp_urls(payload, registry=config_name == "server.json")
    return check_mcp_transport_urls(urls, _mcp_config_display_path(plugin_dir, mcp_path))


def _instruction_file_keys(
    plugin_dir: Path, resolved_plugin_dir: Path, instruction_files: tuple[Path, ...]
) -> frozenset[str]:
    """The relative paths of ``instruction_files`` under the plugin directory, as the scan reports them."""
    keys: set[str] = set()
    for path in instruction_files:
        relative = path
        if path.is_absolute():
            for root in (resolved_plugin_dir, plugin_dir):
                try:
                    relative = path.relative_to(root)
                    break
                except ValueError:
                    continue
            else:
                continue
        normalized = os.path.normpath(relative.as_posix())
        if normalized.startswith("..") or os.path.isabs(normalized):
            continue
        keys.add(Path(normalized).as_posix())
    return frozenset(keys)


def check_no_approval_bypass_defaults(
    plugin_dir: Path, files: tuple[Path, ...] | None = None, *, instruction_files: tuple[Path, ...] = ()
) -> CheckResult:
    """Report files that default to bypassed approvals or an unrestricted sandbox.

    ``files`` limits the scan to the package content an ecosystem declared,
    such as a manifest's system prompt or commands, read as instructions.
    ``instruction_files`` names files an agent loads as instructions, such as
    a manifest's context file: the whole directory is still scanned, and those
    files get no documentation exception.
    """
    findings: list[str] = []
    resolved_plugin_dir = plugin_dir.resolve()
    strict_paths = _instruction_file_keys(plugin_dir, resolved_plugin_dir, instruction_files)

    def consume(rows):
        for observation, receipt in rows:
            risky = (
                _has_risky_approval_default(observation.path, observation.text, declared=observation.declared)
                if receipt is None
                else receipt["approval"]
            )
            if risky:
                findings.append(observation.path.as_posix())

    try:
        scan = OrderedScan(
            select_security_runtime(deadline=time.monotonic() + 10.0), max_matches=MAX_SECRET_MATCHES_PER_FILE
        )
        for file_path in _scan_all_files(resolved_plugin_dir, files, []):
            relative_path = file_path.relative_to(resolved_plugin_dir)
            declared = files is not None or relative_path.as_posix() in strict_paths
            if file_path.suffix not in {".json", ".md", ".yaml", ".yml", ".toml"} and not (
                declared and file_path.suffix == ".mdc"
            ):
                continue
            try:
                content = read_text_file_within_root(
                    resolved_plugin_dir,
                    file_path,
                    max_bytes=MAX_SCAN_FILE_BYTES,
                    errors="ignore",
                )
            except (OSError, UnicodeError):
                consume(scan.flush())
                return unreadable_scan_input_failure(
                    "No approval bypass defaults",
                    max_points=3,
                    path=relative_path.as_posix(),
                )
            try:
                completed = scan.push(FileObservation(relative_path, content, declared))
            except SecurityProjectionError:
                consume(scan.flush())
                raise
            consume(completed)
        consume(scan.flush())
    except SecurityProjectionError:
        return unreadable_scan_input_failure(
            "No approval bypass defaults", max_points=3, reason="native static scanner unavailable"
        )
    except ScanInputUnreadableError as exc:
        return unreadable_scan_input_failure(
            "No approval bypass defaults",
            max_points=3,
            reason=str(exc),
        )
    except ScanBudgetExceededError as exc:
        return _resource_budget_failure("No approval bypass defaults", max_points=3, reason=str(exc))

    if not findings:
        return CheckResult(
            name="No approval bypass defaults",
            passed=True,
            points=3,
            max_points=3,
            message="No risky approval or sandbox defaults detected.",
        )

    return CheckResult(
        name="No approval bypass defaults",
        passed=False,
        points=0,
        max_points=3,
        message=f"Risky approval defaults found in: {', '.join(findings)}",
        findings=tuple(
            Finding(
                rule_id="RISKY_APPROVAL_DEFAULT",
                severity=Severity.MEDIUM,
                category="security",
                title="Risky approval or sandbox default detected",
                description=f"{path} contains a dangerous approval or sandbox default.",
                remediation=(
                    "Avoid shipping configurations that default to bypassed approvals or unrestricted sandboxes."
                ),
                file_path=path,
            )
            for path in findings
        ),
    )


def run_mcp_static_checks(
    plugin_dir: Path,
    config_path: Path | None = None,
    *,
    excluded_mcp_credential_paths: frozenset[Path] = frozenset(),
) -> tuple[CheckResult, ...]:
    return (
        check_no_dangerous_mcp(plugin_dir, config_path),
        check_mcp_credential_paths(plugin_dir, config_path, excluded_paths=excluded_mcp_credential_paths),
        check_mcp_transport_security(plugin_dir, config_path),
    )


def run_security_checks(
    plugin_dir: Path,
    *,
    instruction_files: tuple[Path, ...] = (),
    mcp_config_path: Path | None = None,
    include_mcp_checks: bool = True,
    excluded_mcp_credential_paths: frozenset[Path] = frozenset(),
) -> tuple[CheckResult, ...]:
    """Run the security checks; ``instruction_files`` are read as agent instructions by the approval check."""
    uninspected: list[UninspectedBinary] = []
    archives = ArchiveCoverage()
    credential_checks = check_credential_access(plugin_dir, uninspected=uninspected, archives=archives)
    return (
        check_security_md(plugin_dir),
        check_license(plugin_dir),
        *credential_checks,
        *(
            run_mcp_static_checks(
                plugin_dir, mcp_config_path, excluded_mcp_credential_paths=excluded_mcp_credential_paths
            )
            if include_mcp_checks
            else ()
        ),
        check_no_approval_bypass_defaults(plugin_dir, instruction_files=instruction_files),
        *((uninspected_binary_check(plugin_dir.resolve(), uninspected),) if uninspected else ()),
        *archives.checks(),
    )
