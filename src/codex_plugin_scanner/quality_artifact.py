"""Submission artifact generation for plugin quality results."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path

from codex_plugin_scanner.models import ScanResult
from codex_plugin_scanner.policy import PolicyEvaluation
from codex_plugin_scanner.reporting import serialize_scan_trust
from codex_plugin_scanner.universal_result import build_universal_result
from codex_plugin_scanner.verification import VerificationResult, build_verification_payload
from codex_plugin_scanner.version import __version__

from .safe_output import write_text_atomic_no_follow

_PUBLIC_CHECK_NAMES = frozenset(
    {
        ".app.json parses",
        ".app.json shape",
        ".mcp.json optional",
        ".mcp.json parses",
        ".mcp.json shape",
        "apps optional",
        "apps registry",
        "asset size",
        "assets optional",
        "authorization server metadata",
        "bundle patch path",
        "capability enumeration",
        "Cordis apply(ctx) export",
        "discovery simulation",
        "dsh.bundle declaration",
        "interface assets",
        "interface metadata",
        "marketplace manifest parses",
        "marketplace manifest shape",
        "marketplace name",
        "marketplace optional",
        "mcp config",
        "package.json metadata",
        "plugin.json exists",
        "plugin.json parses",
        "plugin.json shape",
        "plugins listed",
        "policy metadata",
        "remote auth",
        "remote auth metadata",
        "remote destination",
        "remote list",
        "remote reachability",
        "required fields",
        "server registry",
        "skill frontmatter",
        "skill manifests",
        "skill references",
        "skills directory",
        "skills optional",
    }
)
_PUBLIC_STDIO_CHECKS = frozenset(
    {
        "stdio discovery",
        "stdio execution",
        "stdio initialize",
        "stdio launch",
        "stdio protocol",
        "stdio side effects",
    }
)

DEFAULT_EXCLUSIONS = (".git/*", "*.pyc", "__pycache__/*", ".venv/*", "dist/*", "build/*")
DEFAULT_EXCLUDED_DIRECTORIES = frozenset({".git", "__pycache__", ".venv", "build", "dist"})


def _is_excluded(relative_path: str, exclusions: tuple[str, ...]) -> bool:
    return any(fnmatch(relative_path, pattern) for pattern in exclusions)


def _digest_plugin(plugin_dir: Path, exclusions: tuple[str, ...] = DEFAULT_EXCLUSIONS) -> dict[str, object]:
    hasher = hashlib.sha256()
    included = 0
    for root, dir_names, file_names in os.walk(plugin_dir):
        current_root = Path(root)
        dir_names[:] = sorted(name for name in dir_names if name not in DEFAULT_EXCLUDED_DIRECTORIES)
        for file_name in sorted(file_names):
            path = current_root / file_name
            relative = path.relative_to(plugin_dir).as_posix()
            if _is_excluded(relative, exclusions):
                continue
            included += 1
            hasher.update(relative.encode("utf-8"))
            with path.open("rb") as handle:
                while chunk := handle.read(1024 * 1024):
                    hasher.update(chunk)
    return {
        "algorithm": "sha256",
        "value": hasher.hexdigest(),
        "included_files": included,
        "exclusions": list(exclusions),
    }


def _shareable_verification(verification: VerificationResult) -> dict[str, object]:
    """Project outcomes without embedding a local verification transcript."""

    return {
        "verify_pass": verification.verify_pass,
        "workspace": ".",
        "cases": [
            {
                "component": case.component,
                "name": _shareable_check_name(case.name, f"{case.component} {case.classification}"),
                "passed": case.passed,
                "message": "",
                "classification": case.classification,
            }
            for case in verification.cases
        ],
        "traces": [
            {
                "component": trace.component,
                "transport": trace.transport if trace.transport in {"stdio", "streamable-http"} else None,
                "returncode": trace.returncode,
                "timed_out": trace.timed_out,
            }
            for trace in verification.traces
        ],
    }


def _shareable_check_name(name: str, fallback: str) -> str:
    if name in _PUBLIC_CHECK_NAMES:
        return name
    category, separator, _ = name.partition(":")
    return category if separator and category in _PUBLIC_STDIO_CHECKS else fallback


def build_quality_artifact(
    plugin_dir: Path,
    scan_result: ScanResult,
    verification: VerificationResult,
    policy: PolicyEvaluation,
    profile: str,
    *,
    raw_score: int | None = None,
) -> dict[str, object]:
    trust = serialize_scan_trust(scan_result)
    universal = build_universal_result(
        scan_result,
        profile=profile,
        policy_pass=policy.policy_pass,
        verify_pass=verification.verify_pass,
        raw_score=scan_result.score if raw_score is None else raw_score,
        effective_score=scan_result.score,
        verification=build_verification_payload(verification),
    )
    return {
        "schema_version": "plugin-quality.v1",
        "tool_version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "profile": profile,
        "digest": _digest_plugin(plugin_dir),
        "scan": {
            "score": scan_result.score,
            "raw_score": scan_result.score if raw_score is None else raw_score,
            "effective_score": scan_result.score,
            "grade": scan_result.grade,
            "findings_total": len(scan_result.findings),
            "severity_counts": scan_result.severity_counts,
            "trust": trust,
            "universal": universal,
        },
        "verify": _shareable_verification(verification),
        "policy": {
            "policy_pass": policy.policy_pass,
            "severity_failures": list(policy.severity_failures),
            "missing_required_rules": list(policy.missing_required_rules),
            "failed_required_pass_rules": list(policy.failed_required_pass_rules),
        },
    }


def write_quality_artifact(path: Path, artifact: dict[str, object]) -> None:
    write_text_atomic_no_follow(path, json.dumps(artifact, indent=2))
