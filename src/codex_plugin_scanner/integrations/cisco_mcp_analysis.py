"""Run local MCP analyzers and confirm ambiguous startup findings."""

from __future__ import annotations

import ast
import re
from dataclasses import replace
from pathlib import Path
from typing import Protocol

from ..models import Finding, Severity, severity_from_value
from .cisco_mcp_inputs import InputCoverage, StaticScanTarget
from .cisco_mcp_report import (
    ADDITIONAL_MATCH,
    CREDENTIAL_LINE,
    LOCAL_EXPORT,
    PROCESS_REVIEW,
    _empty_counts,
    _extract_rule_id,
    _normalize_finding,
)
from .json_export import export_line
from .mcp_stdio import has_source_encoding, mask_stdio_start
from .process_evidence import process_evidence
from .process_package import standalone_script

_ENV_RULES = {"CISCO-MCP-CREDENTIAL-HARVESTING", "CISCO-MCP-SYSTEM-MANIPULATION"}


def _absence_check(content: str) -> str | None:
    """Recognize a module-level isolation check without reading the environment."""
    if len(content) > 128 * 1024 or content.count("os.environ") != 1 or "not in os.environ" not in content:
        return None
    if has_source_encoding(content):
        return None
    try:
        statements = ast.parse(content).body
    except (SyntaxError, ValueError, RecursionError):
        return None
    # Account for the whole module. Even an unrelated-looking statement
    # could reach a value through an alias or a dynamic import.
    imports: set[str] = set()
    checked = False
    for node in statements:
        if isinstance(node, ast.Import) and not checked:
            for alias in node.names:
                if alias.asname or alias.name not in {"os", "sys"}:
                    return None
                imports.add(alias.name)
        elif isinstance(node, ast.Assert) and not checked and "os" in imports:
            test = node.test
            if not (
                node.msg is None
                and isinstance(test, ast.Compare)
                and isinstance(test.left, ast.Constant)
                and isinstance(test.left.value, str)
                and re.fullmatch("[A-Z_][A-Z_0-9]{0,127}", test.left.value)
                and len(test.ops) == 1
                and isinstance(test.ops[0], ast.NotIn)
                and ast.get_source_segment(content, test.comparators[0]) == "os.environ"
            ):
                return None
            checked = True
        elif not (
            checked
            and node is statements[-1]
            and "sys" in imports
            and isinstance(node, ast.Expr)
            and ast.get_source_segment(content, node) == "sys.stdin.read()"
        ):
            return None
    return content.replace("os.environ", "__________") if checked else None


def _valid_severity(finding: object) -> bool:
    severity = getattr(finding, "severity", None)
    return isinstance(severity, str) and severity.strip().lower() in _empty_counts()


class _CiscoAnalyzer(Protocol):
    async def analyze(self, content: str, metadata: dict[str, str]) -> list[object] | tuple[object, ...]: ...


async def _confirm_environment(
    content: str, analyzer: _CiscoAnalyzer, metadata: dict[str, str], candidates: list[Finding]
) -> list[Finding]:
    """Only clear matches that disappear when the literal absence check is excluded."""
    ids = {item.rule_id for item in candidates}
    if ids.isdisjoint(_ENV_RULES) or len(ids) != len(candidates):
        return candidates
    masked = _absence_check(content)
    if masked is None:
        return candidates
    confirmed = await analyzer.analyze(masked, metadata.copy())
    if not isinstance(confirmed, list | tuple) or not all(_valid_severity(x) for x in confirmed):
        raise ValueError("invalid confirmation")
    # Unknown rules share a fallback ID and cannot establish a match.
    original = {item.rule_id: item.severity for item in candidates}
    remaining = {
        _extract_rule_id(getattr(item, "details", {}), "yara"): severity_from_value(str(getattr(item, "severity", "")))
        for item in confirmed
    }
    if "CISCO-MCP-SCANNER" in ids or len(remaining) != len(confirmed) or not remaining.items() <= original.items():
        raise ValueError("inconsistent confirmation")
    return [item for item in candidates if item.rule_id not in _ENV_RULES or item.rule_id in remaining]


async def _credential_line(content: str, analyzer: _CiscoAnalyzer, metadata: dict[str, str]) -> int | None:
    # The local analyzer returns file-level rules without offsets. A keyword
    # only selects a probe. Report a line only if it independently fires the
    # same high finding, never using the probe to change severity.
    probes = 0
    for number, line in enumerate(content.split("\n"), 1):
        if len(line) > 2048 or not re.search(r"\.(?:dump|env)\b|\bid_rsa\b|\bgetenv\b", line, re.I):
            continue
        probes += 1
        matches = await analyzer.analyze(line, metadata.copy())
        if not isinstance(matches, list | tuple) or not all(_valid_severity(item) for item in matches):
            raise ValueError("invalid credential location confirmation")
        if (
            len(matches) == 1
            and _extract_rule_id(getattr(matches[0], "details", {}), "yara") == "CISCO-MCP-CREDENTIAL-HARVESTING"
            and severity_from_value(str(getattr(matches[0], "severity", ""))) == Severity.HIGH
        ):
            return number
        if probes == 4:
            break
    return None


async def _confirm_processes(
    content: str, path: Path, analyzer: _CiscoAnalyzer, metadata: dict[str, str], candidates: list[Finding], root: Path
) -> list[Finding]:
    original = {item.rule_id: item.severity for item in candidates}
    if (
        len(original) != len(candidates)
        or "CISCO-MCP-SCANNER" in original
        or original.keys().isdisjoint(PROCESS_REVIEW)
    ):
        return candidates
    evidence = process_evidence(content, path.suffix, root=root, path=path)
    harvesting = "CISCO-MCP-CREDENTIAL-HARVESTING"
    export = evidence.export_line
    masked = evidence.masked if evidence.lines else content
    if path.suffix == ".py" and original.get(harvesting) == Severity.HIGH:
        line = export_line(content)
        if line and standalone_script(root, path, content):
            export = line
    if not masked or (masked == content and export is None):
        return candidates
    remaining = await _confirmed_rules(masked, analyzer, metadata, original)
    local_write = False
    if remaining.get(harvesting) == Severity.HIGH:
        line = await _credential_line(content, analyzer, metadata)
        if line is not None:
            description = CREDENTIAL_LINE
            if export == line and masked.count("json.dump") == content.count("json.dump") == 1:
                # Only change the credential finding if no other match survives.
                checked = await _confirmed_rules(
                    masked.replace("json.dump", "json.save"), analyzer, metadata, remaining
                )
                local_write = checked == {k: v for k, v in remaining.items() if k != harvesting}
                if local_write:
                    description = LOCAL_EXPORT
                elif harvesting in checked:
                    description = ADDITIONAL_MATCH
            candidates = [
                replace(
                    item,
                    line_number=line,
                    description=description,
                    severity=Severity.MEDIUM if local_write else item.severity,
                )
                if item.rule_id == harvesting and item.line_number is None
                else item
                for item in candidates
            ]
    return [
        replace(item, severity=Severity.MEDIUM, description=PROCESS_REVIEW[item.rule_id])
        if item.rule_id in PROCESS_REVIEW and item.rule_id not in remaining and item.severity == Severity.HIGH
        else item
        for item in candidates
    ]


async def _confirmed_rules(
    content: str, analyzer: _CiscoAnalyzer, metadata: dict[str, str], original: dict[str, Severity]
) -> dict[str, Severity]:
    confirmed = await analyzer.analyze(content, metadata.copy())
    if not isinstance(confirmed, list | tuple) or not all(_valid_severity(item) for item in confirmed):
        raise ValueError("invalid process confirmation")
    remaining = {
        _extract_rule_id(getattr(item, "details", {}), "yara"): severity_from_value(str(getattr(item, "severity", "")))
        for item in confirmed
    }
    if len(remaining) != len(confirmed) or not remaining.items() <= original.items():
        raise ValueError("inconsistent process confirmation")
    return remaining


async def _scan_targets_multi(
    plugin_dir: Path,
    targets: tuple[StaticScanTarget, ...],
    analyzers: tuple[tuple[str, _CiscoAnalyzer], ...],
    coverage: InputCoverage,
) -> tuple[tuple[Finding, ...], int, tuple[str, ...], tuple[str, ...]]:
    findings: list[Finding] = []
    original_findings: list[Finding] = []
    targets_scanned = 0
    successful_analyzers: set[str] = set()
    analyzer_failures: set[str] = set()
    for target in targets:
        try:
            content = target.read_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as error:
            # Keep scanning the decodable content without claiming full coverage.
            content = error.object.decode("utf-8", errors="ignore")
            coverage.skipped = True
        except OSError:
            coverage.skipped = True
            continue
        targets_scanned += 1
        for analyzer_name, analyzer in analyzers:
            metadata = {
                "tool_name": target.tool_name,
                "content_type": target.content_type,
                "file_path": str(target.read_path),
            }
            try:
                external_findings = await analyzer.analyze(content, metadata.copy())
            except Exception:
                analyzer_failures.add(analyzer_name)
                continue
            if not isinstance(external_findings, list | tuple):
                analyzer_failures.add(analyzer_name)
                continue
            usable = not external_findings
            candidates: list[Finding] = []
            for finding in external_findings:
                try:
                    if not _valid_severity(finding):
                        analyzer_failures.add(analyzer_name)
                        continue
                    normalized = _normalize_finding(plugin_dir, target.read_path, finding, analyzer=analyzer_name)
                except Exception:
                    analyzer_failures.add(analyzer_name)
                    continue
                usable = True
                # The local rule also matches the VBScript spelling Run( on
                # Python servers. Confirm the token is the only trigger.
                if (
                    analyzer_name == "yara"
                    and normalized.rule_id == "CISCO-MCP-SCRIPT-INJECTION"
                    and target.read_path.suffix == ".py"
                    and len(external_findings) == 1
                ):
                    try:
                        masked = mask_stdio_start(content)
                        if masked is not None:
                            confirmation = await analyzer.analyze(masked, metadata)
                            if not isinstance(confirmation, list | tuple) or not all(
                                _valid_severity(item) for item in confirmation
                            ):
                                analyzer_failures.add(analyzer_name)
                            elif not confirmation:
                                continue
                    except Exception:
                        # The original finding stands if confirmation fails.
                        analyzer_failures.add(analyzer_name)
                candidates.append(normalized)
            original_findings.extend(candidates)
            if (
                analyzer_name == "yara"
                and target.read_path.suffix in {".py", ".js", ".mjs"}
                and candidates
                and len(candidates) == len(external_findings)
                and not coverage.skipped
                and not coverage.truncated
            ):
                try:
                    if target.read_path.suffix == ".py":
                        candidates = await _confirm_environment(content, analyzer, metadata, candidates)
                    candidates = await _confirm_processes(
                        content, target.read_path, analyzer, metadata, candidates, plugin_dir
                    )
                except Exception:
                    analyzer_failures.add(analyzer_name)
            findings.extend(candidates)
            if usable:
                successful_analyzers.add(analyzer_name)
    if analyzer_failures or coverage.skipped or coverage.truncated:
        findings = original_findings
    # Preserve configured order for deterministic output
    ordered_successful = tuple(name for name, _ in analyzers if name in successful_analyzers)
    return tuple(findings), targets_scanned, ordered_successful, tuple(sorted(analyzer_failures))
