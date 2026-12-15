"""Summarize labeled scanner appeals from JSON issue metadata on stdin."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from typing import Any

APPEAL_LABEL = "scanner-appeal"
DISPOSITIONS = {
    "scanner-appeal: corrected": "corrected",
    "scanner-appeal: upheld": "upheld",
    "scanner-appeal: closed without decision": "closedWithoutDecision",
}


def summarize_appeals(issues: object) -> dict[str, Any]:
    if not isinstance(issues, list):
        raise ValueError("expected a JSON array of issue metadata")

    seen: set[int] = set()
    counts: Counter[str] = Counter()
    for issue in issues:
        if not isinstance(issue, dict) or type(issue.get("number")) is not int or issue["number"] < 1:
            raise ValueError("each row must have a positive issue number")
        labels = issue.get("labels")
        if not isinstance(labels, list) or any(not isinstance(label, str) for label in labels):
            raise ValueError("each row must have a list of label names")
        if APPEAL_LABEL not in labels:
            continue
        if issue["number"] in seen:
            raise ValueError("duplicate scanner appeal")
        seen.add(issue["number"])

        dispositions = set(labels) & DISPOSITIONS.keys()
        if len(dispositions) > 1:
            raise ValueError("scanner appeal has multiple disposition labels")
        outcome = DISPOSITIONS[next(iter(dispositions))] if dispositions else "pending"
        counts[outcome] += 1

    reviewed = counts["corrected"] + counts["upheld"]
    return {
        "schemaVersion": "scanner-appeal-metrics.v1",
        "appeals": len(seen),
        "pending": counts["pending"],
        "closedWithoutDecision": counts["closedWithoutDecision"],
        "reviewed": reviewed,
        "corrected": counts["corrected"],
        "upheld": counts["upheld"],
        "overturnRate": counts["corrected"] / reviewed if reviewed else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        report = summarize_appeals(json.load(sys.stdin))
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
