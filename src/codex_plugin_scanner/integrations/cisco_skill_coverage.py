"""Public-safe coverage metadata from Cisco Skill Scanner reports."""

# Names assigned by the built-in analyzers in the pinned Skill Scanner package.
_ANALYZER_NAMES = frozenset(
    {
        "aidefense_analyzer",
        "behavioral_analyzer",
        "bytecode",
        "cross_skill_scanner",
        "llm_analyzer",
        "meta_analyzer",
        "pipeline",
        "static_analyzer",
        "trigger_analyzer",
        "virustotal_analyzer",
    }
)


def extract_analyzers_used(results: list[object]) -> tuple[str, ...]:
    analyzers: list[str] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        names = result.get("analyzers_used")
        if isinstance(names, list):
            analyzers.extend(name for name in names if isinstance(name, str) and name in _ANALYZER_NAMES)
    return tuple(dict.fromkeys(analyzers))


def extract_analyzer_gaps(summary: dict[str, object], results: list[object]) -> tuple[str, ...]:
    """Preserve a reported failure even when its analyzer name is unavailable."""
    failed: list[object] = []
    for key in ("failed_analyzers", "analyzers_failed", "analyzer_errors"):
        entries = summary.get(key)
        if isinstance(entries, dict | list | tuple):
            failed.extend(entries)
    for result in results:
        if isinstance(result, dict) and str(result.get("status") or "").strip().lower() in {
            "failed",
            "error",
            "timed_out",
            "timeout",
        }:
            failed.append(result)

    names: list[str] = []
    for entry in failed:
        if isinstance(entry, dict):
            entry = entry.get("analyzer") or entry.get("analyzer_name") or entry.get("name")
        name = entry.strip() if isinstance(entry, str) else ""
        names.append(name if name in _ANALYZER_NAMES else "unknown-analyzer")
    return tuple(dict.fromkeys(names))
