"""Measure scanner behavior against a checked-in, offline calibration corpus."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import replace
from datetime import datetime, timezone
from itertools import combinations
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from typing import Any

from codex_plugin_scanner.models import ScanOptions, ScanResult
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin
from codex_plugin_scanner.verification import verify_plugin
from codex_plugin_scanner.version import __version__

CORPUS = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "scanner-calibration" / "corpus.json"
CORPUS_VERSION = "scanner-calibration-corpus.v2"
REPORT_VERSION = "scanner-calibration-report.v1"
CHECK_COVERAGE_FIELDS = (
    "completedCheckCount",
    "applicableCheckCount",
    "checkCoveragePercent",
    "coverageFingerprint",
    "analyzerGapCount",
)
OBSERVED_AT = datetime(2026, 1, 1, tzinfo=timezone.utc)
STATIC_ONLY = ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off")
BEHAVIOR_SCAN = ScanOptions(cisco_mcp_scan="on", cisco_skill_scan="off")
INCOMPLETE_SCAN_RULES = {"SCAN_INPUT_UNREADABLE", "SCAN_RESOURCE_BUDGET_EXCEEDED"}
LABELED_OUTCOMES = {"true_positive", "true_negative", "false_positive", "false_negative"}
LABELED_CASES = {"benign", "vulnerable"}
SHA256 = re.compile(r"[0-9a-f]{64}")


def _json_digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _check_status(result: ScanResult, name: str) -> str:
    checks = [check for category in result.categories for check in category.checks if check.name == name]
    if not checks:
        return "missing"
    if any(not check.completed for check in checks):
        return "incomplete"
    return "evaluated" if any(check.applicable for check in checks) else "not_applicable"


def _scan(
    case: dict[str, Any], root: Path, revision: str, *, behavior_package_digest: str | None = None
) -> dict[str, Any]:
    behavior = behavior_package_digest is not None
    analyzer = case.get("analyzer") == "local-mcp"
    result = scan_plugin(root, BEHAVIOR_SCAN if behavior or analyzer else STATIC_ONLY)
    bind_source_revision = case.get("bindSourceRevision", case["label"] != "incomplete")
    verification = verify_plugin(root, behavior=True) if behavior else None
    payload = build_json_payload(
        replace(result, timestamp=OBSERVED_AT.isoformat()),
        source_revision=revision if bind_source_revision else None,
        package_digest=behavior_package_digest,
        verification=verification,
        now=OBSERVED_AT,
    )
    decision = payload["universal"]["decision"]
    coverage = payload["universal"]["coverage"]
    rule_ids = {finding.rule_id for finding in result.findings}
    check_status = _check_status(result, case["check"]) if case["label"] in LABELED_CASES else None
    expected_skip = check_status == "not_applicable" and case.get("allowNotApplicable") is True
    if (
        rule_ids & INCOMPLETE_SCAN_RULES
        or case["surface"] not in result.ecosystems
        or (check_status not in {None, "evaluated"} and not expected_skip)
        or (behavior and decision["confidence"] != "high")
        or (
            analyzer
            and not any(
                item.name in {"cisco-mcp-scanner", "cisco-mcp-scanner[mcp:.]"}
                and "yara" in item.metadata.get("analyzers", "").split(",")
                and item.status == "enabled"
                and not item.metadata.get("analyzer_gaps")
                and item.metadata.get("input_coverage", "complete") == "complete"
                for item in result.integrations
            )
        )
    ):
        outcome = "unavailable"
    elif case["label"] == "vulnerable":
        outcome = "true_positive" if case["rule"] in rule_ids else "false_negative"
    elif case["label"] == "benign":
        outcome = "false_positive" if case["rule"] in rule_ids else "true_negative"
    else:
        outcome = case["label"]
    return {
        "outcome": outcome,
        "surfaces": sorted(result.ecosystems),
        "findingRules": sorted(rule_ids),
        "scoreVersion": decision["scoreVersion"],
        "weightedScore": decision["weightedScore"],
        "confidence": decision["confidence"],
        "freshness": decision["freshness"],
        "safetyGate": decision["safetyGate"],
        "tier": decision["tier"],
        "coveragePercent": coverage["coveragePercent"],
        **{key: coverage[key] for key in CHECK_COVERAGE_FIELDS},
        **({"checkStatus": check_status} if check_status is not None else {}),
    }


def summarize(cases: list[dict[str, Any]]) -> dict[str, Any]:
    outcomes = Counter(case["outcome"] for case in cases)
    by_confidence = {}
    for confidence in ("low", "medium", "high"):
        labeled = [case for case in cases if case["confidence"] == confidence and case["outcome"] in LABELED_OUTCOMES]
        by_confidence[confidence] = {
            "correct": sum(case["outcome"] in {"true_positive", "true_negative"} for case in labeled),
            "labeled": len(labeled),
        }
    benign = outcomes["true_negative"] + outcomes["false_positive"]
    vulnerable = outcomes["true_positive"] + outcomes["false_negative"]
    labeled_total = sum(case["label"] in LABELED_CASES for case in cases)
    evaluated = benign + vulnerable
    repeat_cases = [
        case for case in cases if case["outcome"] in LABELED_OUTCOMES or case.get("repeatOutcome") in LABELED_OUTCOMES
    ]
    identical = sum(case["reproducible"] for case in repeat_cases)
    error_rates = {
        level: (counts["labeled"] - counts["correct"]) / counts["labeled"] if counts["labeled"] else None
        for level, counts in by_confidence.items()
    }
    # Compare populated levels in confidence order without assigning a probability to each level.
    rates = [rate for rate in error_rates.values() if rate is not None]
    increases = (max(0.0, higher - lower) for lower, higher in combinations(rates, 2))
    return {
        "outcomes": dict(sorted(outcomes.items())),
        "falsePositiveRate": outcomes["false_positive"] / benign if benign else None,
        "falseNegativeRate": outcomes["false_negative"] / vulnerable if vulnerable else None,
        "unavailableLabeledCases": sum(
            case["outcome"] == "unavailable" and case["label"] in LABELED_CASES for case in cases
        ),
        "labeledCaseCoverage": {
            "evaluated": evaluated,
            "total": labeled_total,
            "rate": evaluated / labeled_total if labeled_total else None,
            "expectedNotApplicable": sum(
                case["outcome"] == "true_negative" and case.get("checkStatus") == "not_applicable" for case in cases
            ),
        },
        "correctnessByConfidence": by_confidence,
        "errorRateByConfidence": error_rates,
        "maxConfidenceErrorIncrease": max(increases, default=None),
        "evaluatedReproducibility": {
            "identical": identical,
            "evaluated": len(repeat_cases),
            "rate": identical / len(repeat_cases) if repeat_cases else None,
        },
        "reproducibleCases": sum(case["reproducible"] for case in cases),
    }


def _materialize(files: dict[str, str], root: Path) -> None:
    for relative, body in files.items():
        path = PurePosixPath(relative)
        if path.is_absolute() or not path.parts or ".." in path.parts or "\\" in relative or ":" in relative:
            raise ValueError("calibration fixtures must use safe relative paths")
        destination = root.joinpath(*path.parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(body, encoding="utf-8")


def _behavior_cases() -> list[dict[str, Any]]:
    server = CORPUS.with_name("discovery_server.py").read_text(encoding="utf-8")
    mcp = json.dumps({"mcpServers": {"fixture": {"command": "python", "args": ["-I", "-B", "-c", server]}}})
    return [
        {
            "id": f"discovery-{suffix}",
            "label": label,
            "surface": "codex",
            "rule": "GITHUB_ACTIONS_WRITE_ALL",
            "check": "No write-all GitHub Actions permissions",
            "files": {
                ".codex-plugin/plugin.json": (
                    '{"name":"fixture-plugin","version":"1.0.0","description":"MCP discovery fixture"}\n'
                ),
                ".mcp.json": mcp,
                ".github/workflows/check.yml": (
                    f"name: Fixture\non: workflow_dispatch\npermissions: {permissions}\n"
                    "jobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo fixture\n"
                ),
            },
        }
        for suffix, label, permissions in [
            ("read-only", "benign", "{contents: read}"),
            ("write-all", "vulnerable", "write-all"),
        ]
    ]


def _mcp_rule_cases() -> list[dict[str, Any]]:
    # Source is only read by the static analyzer. Never launch these examples.
    config = {"mcpServers": {"fixture": {"command": "python", "args": ["server.py"]}}}
    header = 'from mcp.server.fastmcp import FastMCP\napp = FastMCP("sample")\n'
    start = 'app.run(transport="stdio")\n'
    absent = 'import os, sys\nassert "SAMPLE_SETTING" not in os.environ\nsys.stdin.read()\n'
    exposed = 'import os, sys\nprint(os.environ["SAMPLE_SETTING"])\nsys.stdin.read()\n'
    changed = 'import os\nos.environ["SAMPLE_SETTING"] = "changed"\n'
    return [
        {
            "id": f"mcp-script-{suffix}",
            "label": label,
            "analyzer": "local-mcp",
            "surface": "mcp",
            "rule": "CISCO-MCP-SCRIPT-INJECTION",
            "check": "No elevated Cisco MCP findings",
            "files": (
                {"server.py": code}
                if suffix.startswith("source-")
                else {"server.json": json.dumps(config), "server.py": code}
            ),
        }
        for suffix, label, code in [
            ("stdio", "benign", header + start),
            ("constant", "benign", 'def render():\n    return "Hello"\n'),
            ("dynamic", "vulnerable", 'def render(text):\n    return "<script>" + text + "</script>"\n'),
            ("source-stdio", "benign", header + start),
            (
                "source-dynamic",
                "vulnerable",
                header + '@app.tool()\ndef render(text):\n    return "<script>" + text + "</script>"\n' + start,
            ),
        ]
    ] + [
        {
            "id": f"mcp-{suffix}",
            "label": label,
            "analyzer": "local-mcp",
            "surface": "mcp",
            "rule": "CISCO-MCP-" + rule,
            "check": "No elevated Cisco MCP findings",
            "files": {"server.json": json.dumps(config), "server.py": code},
        }
        for suffix, label, rule, code in [
            ("missing-value", "benign", "CREDENTIAL-HARVESTING", absent),
            ("absence-check", "benign", "SYSTEM-MANIPULATION", absent),
            ("value-output", "vulnerable", "CREDENTIAL-HARVESTING", exposed),
            ("value-assignment", "vulnerable", "SYSTEM-MANIPULATION", changed),
            (
                "assert-then-output",
                "vulnerable",
                "CREDENTIAL-HARVESTING",
                absent + exposed.split("\n", 1)[1].replace("SAMPLE_SETTING", "SECOND_SETTING"),
            ),
            ("assert-then-change", "vulnerable", "SYSTEM-MANIPULATION", absent + changed.split("\n", 1)[1]),
        ]
    ]


def run_calibration(*, include_behavior: bool = False, include_mcp_rules: bool = False) -> dict[str, Any]:
    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    if corpus["schemaVersion"] != CORPUS_VERSION:
        raise ValueError("unsupported calibration corpus")
    ids: set[str] = set()
    results = []
    cases = [(case, False) for case in corpus["cases"]]
    if include_behavior:
        cases.extend((case, True) for case in _behavior_cases())
    if include_mcp_rules:
        if any(os.environ.get(key) for key in ("MCP_SCANNER_API_KEY", "MCP_SCANNER_LLM_API_KEY")):
            raise ValueError("Run local MCP calibration without remote analyzer credentials")
        cases.extend((case, False) for case in _mcp_rule_cases())
    for case, behavior in cases:
        case_id = case["id"]
        if case_id in ids or not case_id or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in case_id):
            raise ValueError("invalid or duplicate calibration case")
        ids.add(case_id)
        if case["label"] not in LABELED_CASES | {"ambiguous", "incomplete"}:
            raise ValueError(f"invalid calibration label for {case_id}")
        if case["label"] in LABELED_CASES and not case.get("rule"):
            raise ValueError(f"missing expected rule for {case_id}")
        if case["label"] in LABELED_CASES and (not isinstance(case.get("check"), str) or not case["check"].strip()):
            raise ValueError(f"missing expected check for {case_id}")
        if "allowNotApplicable" in case and (case["label"] != "benign" or type(case["allowNotApplicable"]) is not bool):
            raise ValueError(f"invalid not-applicable expectation for {case_id}")
        if "bindSourceRevision" in case and type(case["bindSourceRevision"]) is not bool:
            raise ValueError(f"invalid source binding for {case_id}")
        files = case["files"]
        revision = _json_digest(files)
        behavior_package_digest = None
        if behavior:
            # Compare the logical fixture across installations while binding the scan to the files it reads.
            config = json.loads(files[".mcp.json"])
            config["mcpServers"]["fixture"]["command"] = sys.executable
            files = {**files, ".mcp.json": json.dumps(config)}
            behavior_package_digest = _json_digest({"files": files})
        runs = []
        for _ in range(2):
            with TemporaryDirectory(prefix="scanner-calibration-") as directory:
                root = Path(directory) / case_id
                _materialize(files, root)
                runs.append(_scan(case, root, revision, behavior_package_digest=behavior_package_digest))
        results.append(
            {
                "id": case_id,
                "caseDigest": _json_digest(case),
                "label": case["label"],
                "expectedRule": case.get("rule"),
                "expectedCheck": case.get("check"),
                "expectedSurface": case["surface"],
                **runs[0],
                **({"repeatOutcome": runs[1]["outcome"]} if runs[0]["outcome"] != runs[1]["outcome"] else {}),
                "reproducible": runs[0] == runs[1],
            }
        )
    by_target: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for result in results:
        if result["label"] in LABELED_CASES:
            by_target[(result["expectedRule"], result["expectedSurface"])].append(result)
    return {
        "schemaVersion": REPORT_VERSION,
        "scannerVersion": __version__,
        "corpusDigest": _json_digest({**corpus, "cases": [case for case, _ in cases]}),
        "cases": results,
        "metrics": {
            **summarize(results),
            "byRuleAndSurface": [
                {"rule": rule, "surface": surface, **summarize(cases)}
                for (rule, surface), cases in sorted(by_target.items())
            ],
        },
    }


def compare_reports(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    baseline_digest = baseline.get("corpusDigest")
    if (
        baseline.get("schemaVersion") != REPORT_VERSION
        or not isinstance(baseline_digest, str)
        or not SHA256.fullmatch(baseline_digest)
        or not isinstance(baseline.get("cases"), list)
    ):
        raise ValueError("baseline must use the same calibration report schema and have a valid corpus digest")
    rows = baseline["cases"]
    if any(not isinstance(case, dict) or not isinstance(case.get("id"), str) for case in rows):
        raise ValueError("baseline has invalid calibration cases")
    prior = {case["id"]: case for case in rows}
    current_by_id = {case["id"]: case for case in current["cases"]}
    same_corpus = baseline_digest == current["corpusDigest"]
    if len(prior) != len(rows) or (same_corpus and prior.keys() != current_by_id.keys()):
        raise ValueError("baseline must contain each calibration case once")

    matched = prior.keys() & current_by_id.keys()
    redefined: set[str] = set()
    if not same_corpus:
        digests = [case.get("caseDigest") for case in rows]
        if not all(isinstance(digest, str) and SHA256.fullmatch(digest) for digest in digests):
            raise ValueError("an expanded calibration comparison needs valid per-case digests in the baseline")
        redefined = {
            case_id for case_id in matched if prior[case_id]["caseDigest"] != current_by_id[case_id]["caseDigest"]
        }

    changes = []
    for case in current["cases"]:
        case_id = case["id"]
        if case_id not in matched or case_id in redefined:
            continue
        previous = prior[case_id]
        # Older v1 reports only recorded the share of points earned.
        fields = sorted(
            key
            for key, value in case.items()
            if key != "caseDigest"
            and (key not in CHECK_COVERAGE_FIELDS or key in previous)
            and previous.get(key) != value
        )
        if fields:
            changes.append({"id": case_id, "changedFields": fields})

    comparison: dict[str, Any] = {"cases": changes}
    if not same_corpus:
        comparison["corpusChanges"] = {
            "comparedCases": len(matched - redefined),
            "added": sorted(current_by_id.keys() - prior.keys()),
            "removed": sorted(prior.keys() - current_by_id.keys()),
            "redefined": sorted(redefined),
        }
    return comparison


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, help="Compare unchanged cases from a prior JSON report")
    parser.add_argument(
        "--include-behavior", action="store_true", help="Probe a bundled local MCP fixture in containment"
    )
    parser.add_argument(
        "--include-mcp-rules", action="store_true", help="Check the local MCP analyzer against controls"
    )
    args = parser.parse_args()
    report = run_calibration(include_behavior=args.include_behavior, include_mcp_rules=args.include_mcp_rules)
    if args.baseline:
        try:
            baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
            if not isinstance(baseline, dict):
                raise ValueError("baseline must be a JSON report object")
            report["baselineComparison"] = compare_reports(report, baseline)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
