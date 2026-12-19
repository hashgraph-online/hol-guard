"""Public-safe coverage metadata from Cisco Skill Scanner reports."""

from ..models import Severity

# Names assigned by the built-in analyzers in the pinned Skill Scanner releases.
_ANALYZER_NAMES = frozenset(
    {
        "aidefense_analyzer",
        "behavioral_analyzer",
        "bytecode",
        "content_extractor",
        "correlation",
        "cross_skill_scanner",
        "llm_analyzer",
        "meta_analyzer",
        "osv_analyzer",
        "pipeline",
        "skill_loader",
        "static_analyzer",
        "trigger_analyzer",
        "virustotal_analyzer",
    }
)


_INCOMPLETE = {"failed", "error", "timed_out", "timeout"}
_COMPLETE = {"ok", "completed", "complete", "success", "succeeded", "passed", "scanned"}
_SEVERITIES = frozenset(severity.value for severity in Severity)


def report_findings(
    results: object, cross_skill_findings: object
) -> tuple[list[tuple[dict[str, object] | None, dict[str, object]]], int, bool]:
    """Retain readable findings even if the report cannot prove complete coverage."""
    rows: list[tuple[dict[str, object] | None, dict[str, object]]] = []
    valid = isinstance(results, list)
    scanned = 0

    def collect(result: dict[str, object] | None, entries: object) -> None:
        nonlocal valid
        if not isinstance(entries, list):
            valid = False
            return
        count = result.get("findings_count", len(entries)) if result is not None else len(entries)
        if type(count) is not int or count != len(entries):
            valid = False
        for entry in entries:
            if not isinstance(entry, dict):
                valid = False
                continue
            if str(entry.get("severity")).strip().lower() not in _SEVERITIES:
                valid = False
            rows.append((result, entry))

    for result in results if isinstance(results, list) else []:
        if not isinstance(result, dict):
            valid = False
            continue
        status = str(result.get("status") or "").strip().lower()
        if status == "skipped" or result.get("skipped") is True:
            valid = False
        elif status not in _INCOMPLETE:
            scanned += 1
        elif "findings" not in result:
            continue
        collect(result, result.get("findings"))
    # Directory-wide findings contribute to the total without adding a scanned skill.
    collect(None, cross_skill_findings)
    return rows, scanned, valid


def extract_analyzers_used(results: list[object]) -> tuple[str, ...]:
    analyzers: list[str] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        names = result.get("analyzers_used")
        if isinstance(names, list):
            analyzers.extend(name for name in names if isinstance(name, str) and name in _ANALYZER_NAMES)
    return tuple(dict.fromkeys(analyzers))


def extract_analyzer_gaps(
    summary: dict[str, object], results: list[object], *, report: dict[str, object]
) -> tuple[str, ...]:
    """Preserve a reported failure even when its analyzer name is unavailable."""
    failed: list[object] = []
    for result in (report, summary, *results):
        if not isinstance(result, dict):
            continue
        for key in ("failed_analyzers", "analyzers_failed", "analyzer_errors"):
            entries = result.get(key)
            if isinstance(entries, dict | list | tuple):
                failed.extend(entries)
            elif entries:
                failed.append(None)
        # The vendor omits status on normal reports. Explicit partial or unknown states
        # cannot establish completion, even if every count happens to match.
        if "status" in result and str(result["status"]).strip().lower() not in _COMPLETE:
            failed.append(result)
        if result.get("skipped", False) is not False or result.get("completed", True) is not True:
            failed.append(result)

    names: list[str] = []
    for entry in failed:
        if isinstance(entry, dict):
            entry = entry.get("analyzer") or entry.get("analyzer_name") or entry.get("name")
        name = entry.strip() if isinstance(entry, str) else ""
        names.append(name if name in _ANALYZER_NAMES else "unknown-analyzer")
    return tuple(dict.fromkeys(names))
