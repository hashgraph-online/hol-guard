"""Run local MCP analyzers and confirm ambiguous startup findings."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from ..models import Finding
from .cisco_mcp_inputs import InputCoverage, StaticScanTarget
from .cisco_mcp_report import _empty_counts, _normalize_finding
from .mcp_stdio import mask_stdio_start


def _valid_severity(finding: object) -> bool:
    severity = getattr(finding, "severity", None)
    return isinstance(severity, str) and severity.strip().lower() in _empty_counts()


class _CiscoAnalyzer(Protocol):
    async def analyze(self, content: str, metadata: dict[str, str]) -> list[object] | tuple[object, ...]: ...


async def _scan_targets_multi(
    plugin_dir: Path,
    targets: tuple[StaticScanTarget, ...],
    analyzers: tuple[tuple[str, _CiscoAnalyzer], ...],
    coverage: InputCoverage,
) -> tuple[tuple[Finding, ...], int, tuple[str, ...], tuple[str, ...]]:
    findings: list[Finding] = []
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
                findings.append(normalized)
            if usable:
                successful_analyzers.add(analyzer_name)
    # Preserve configured order for deterministic output
    ordered_successful = tuple(name for name, _ in analyzers if name in successful_analyzers)
    return tuple(findings), targets_scanned, ordered_successful, tuple(sorted(analyzer_failures))
