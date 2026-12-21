"""Check the standalone Rust denial against the resident's link-removal fixtures."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.guard.hook_review.hook_fail_closed import RENDER_UNAVAILABLE_REASON
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_answer

FIXTURE = Path(__file__).resolve().parents[1] / "tests/fixtures/guard-review-link-strip.v1.json"


def _cases() -> list[dict[str, Any]]:
    document = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert document["schema"] == "guard-review-link-strip-parity.v1"
    cases = document["cases"]
    assert cases, "the fixture records at least one case"
    return cases


@pytest.mark.parametrize("case", _cases(), ids=lambda case: str(case["name"]))
def test_without_raw_url_matches_the_recorded_strip(case: dict[str, Any]) -> None:
    # Exercise the CLI contract independently of the hook's live transport budget.
    response = runtime_answer(
        "native-hook-unavailable-verdict-v1",
        "hook-unavailable-event",
        {
            "harness": "omp",
            "verdict": {"decision": "deny", "reason": case["reason"]},
            "approval_url": case["approval_url"],
        },
        output_limit=64 * 1024,
        timeout_seconds=5.0,
        allow_bundled_helper=True,
    )
    assert response is not None
    assert response["decision"] == "deny"
    assert response["reason"] == (case["stripped"] or RENDER_UNAVAILABLE_REASON)
    assert case["approval_url"] not in str(response)
