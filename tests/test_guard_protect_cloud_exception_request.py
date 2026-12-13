"""A Cloud policy block files a package exception request and shows its link."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard.cli import protect_approvals

_PLAN = {
    "exception_requests": [
        {"ecosystem": "pypi", "packageName": "pyyaml", "packageVersion": "6.0.3", "scope": "package", "reason": "r"}
    ]
}


def _blocked_payload(*, dry_run: bool = False) -> dict[str, object]:
    return {
        "dry_run": dry_run,
        "verdict": {"action": "block", "blocking": True},
        "supply_chain_evaluation": {"decision": "block", "user_copy": {"summary": "Blocked by policy."}},
    }


def test_cloud_policy_block_shows_the_filed_request_link(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[list[dict[str, object]]] = []

    def file_requests(_store: object, requests: list[dict[str, object]]) -> dict[str, object]:
        sent.append(requests)
        return {
            "review_url": "https://guard.example/guard/ai-firewall/packages",
            "requests": [{"request_id": "req-1", "package": "pyyaml", "version": "6.0.3", "reused": False}],
        }

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.cloud_exception_requests.file_supply_chain_exception_requests",
        file_requests,
    )
    payload = _blocked_payload()
    protect_approvals._file_cloud_policy_exception_requests(payload, _PLAN, store=object())

    assert sent == [_PLAN["exception_requests"]]
    user_copy = payload["supply_chain_evaluation"]["user_copy"]
    assert user_copy["harness_message"] == (
        "Guard asked a workspace admin to allow pyyaml 6.0.3. "
        "Approve it here: https://guard.example/guard/ai-firewall/packages"
    )
    assert user_copy["dashboard_url"] == "https://guard.example/guard/ai-firewall/packages"
    assert user_copy["summary"] == "Blocked by policy."
    assert payload["verdict"] == {"action": "block", "blocking": True}


def test_dry_run_and_filing_failures_leave_the_block_copy_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_store: object, _requests: object) -> dict[str, object]:
        raise RuntimeError("cloud down")

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.cloud_exception_requests.file_supply_chain_exception_requests",
        fail,
    )
    for payload in (_blocked_payload(dry_run=True), _blocked_payload()):
        protect_approvals._file_cloud_policy_exception_requests(payload, _PLAN, store=object())
        assert payload["supply_chain_evaluation"]["user_copy"] == {"summary": "Blocked by policy."}
        assert "cloud_exception_requests" not in payload
    untouched = _blocked_payload()
    protect_approvals._file_cloud_policy_exception_requests(untouched, {"exception_requests": []}, store=object())
    assert "review_hint" not in untouched
