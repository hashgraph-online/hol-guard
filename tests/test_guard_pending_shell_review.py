"""Two calls must reach native review while the inbox retains one pending request."""

from typing import Any

import pytest

from tests import test_guard_benign_false_positive_gate as gate
from tests.native_gate_retry import BUDGET_MISS_REASONS, approval_snapshot

gate_environment = gate.gate_environment


@pytest.mark.parametrize("harness", ["omp", "claude-code"])
def test_pending_shell_review_repeated(harness: str, gate_environment, monkeypatch: pytest.MonkeyPatch) -> None:
    fixture, worker = gate_environment
    (case,) = (c for c in gate._CASES if c.base_id == "pending-shell-review-repeated" and c.harness == harness)
    review = worker.review_http_payload

    def send(*, payload: dict[str, object], **kwargs: Any) -> dict[str, object]:
        wire = {**payload, "guard_remaining_ms": 5000 - attempt}
        call_id = f"{case.case_id}-{attempt}"
        if harness == "claude-code":
            del wire["tool_call_id"]
            wire.update(tool_use_id=call_id, prompt_id=f"turn-{attempt}")
            shell_input = payload["tool_input"]
            assert isinstance(shell_input, dict)
            wire["tool_input"] = {**shell_input, "description": f"Record attempt {attempt}"}
        else:
            wire["tool_call_id"] = call_id
        return review(payload=wire, **kwargs)

    monkeypatch.setattr(worker, "review_http_payload", send)

    def check(expected: int) -> dict[str, int]:
        result, added = gate._review(case, fixture, worker)
        assert gate._decision(result) != "allow"
        assert gate._reason(result) not in BUDGET_MISS_REASONS
        assert added == expected, gate._describe(case, result, added)
        return approval_snapshot(worker.store)

    original = approval_snapshot(worker.store)
    attempt = 1
    first = check(expected=1)
    (pending_id,) = first.keys() - original.keys()
    attempt = 2
    second = check(expected=0)
    assert second[pending_id] > first[pending_id]
