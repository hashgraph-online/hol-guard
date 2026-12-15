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
    protect_approvals._file_cloud_policy_exception_requests(payload, _PLAN, store=object(), requested_dry_run=False)

    assert sent == [_PLAN["exception_requests"]]
    user_copy = payload["supply_chain_evaluation"]["user_copy"]
    assert user_copy["harness_message"] == (
        "Guard asked a workspace admin to allow pyyaml 6.0.3. "
        "Approve it here: https://guard.example/guard/ai-firewall/packages"
    )
    assert user_copy["dashboard_url"] == "https://guard.example/guard/ai-firewall/packages"
    assert user_copy["summary"] == "Blocked by policy."
    assert payload["verdict"] == {"action": "block", "blocking": True}


def test_user_dry_run_never_files(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []

    def record(_store: object, requests: object) -> dict[str, object]:
        calls.append(requests)
        raise RuntimeError("must not be called")

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.cloud_exception_requests.file_supply_chain_exception_requests",
        record,
    )
    payload = _blocked_payload(dry_run=True)
    protect_approvals._file_cloud_policy_exception_requests(payload, _PLAN, store=object(), requested_dry_run=True)
    assert calls == []
    assert payload["supply_chain_evaluation"]["user_copy"] == {"summary": "Blocked by policy."}


def test_advisory_dry_run_flag_still_files_on_a_real_install(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []

    def record(_store: object, requests: object) -> dict[str, object]:
        calls.append(requests)
        return {"review_url": "https://guard.example/review", "requests": [{"package": "pyyaml", "version": "6.0.3"}]}

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.cloud_exception_requests.file_supply_chain_exception_requests",
        record,
    )
    payload = _blocked_payload(dry_run=True)
    protect_approvals._file_cloud_policy_exception_requests(payload, _PLAN, store=object(), requested_dry_run=False)
    assert len(calls) == 1
    assert "https://guard.example/review" in payload["supply_chain_evaluation"]["user_copy"]["harness_message"]


def test_filing_failure_leaves_the_block_copy_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_store: object, _requests: object) -> dict[str, object]:
        raise RuntimeError("cloud down")

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.cloud_exception_requests.file_supply_chain_exception_requests",
        fail,
    )
    payload = _blocked_payload()
    protect_approvals._file_cloud_policy_exception_requests(payload, _PLAN, store=object(), requested_dry_run=False)
    assert payload["supply_chain_evaluation"]["user_copy"] == {"summary": "Blocked by policy."}
    assert "cloud_exception_requests" not in payload
    untouched = _blocked_payload()
    protect_approvals._file_cloud_policy_exception_requests(
        untouched, {"exception_requests": []}, store=object(), requested_dry_run=False
    )
    assert "review_hint" not in untouched


def test_loopback_cloud_link_stays_in_the_message_not_the_dashboard_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.cloud_exception_requests.file_supply_chain_exception_requests",
        lambda _store, _requests: {
            "review_url": "http://127.0.0.1:3000/guard/ai-firewall/packages",
            "requests": [{"package": "pyyaml", "version": "6.0.3"}],
        },
    )
    payload = _blocked_payload()
    protect_approvals._file_cloud_policy_exception_requests(payload, _PLAN, store=object(), requested_dry_run=False)
    user_copy = payload["supply_chain_evaluation"]["user_copy"]
    assert "http://127.0.0.1:3000/guard/ai-firewall/packages" in user_copy["harness_message"]
    assert "dashboard_url" not in user_copy


def test_one_failed_package_keeps_the_requests_cloud_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import cloud_exception_requests

    responses: list[object] = [{"item": {"requestId": "req-1"}}, RuntimeError("cloud down")]

    def sync_request(*_args: object, **_kwargs: object) -> dict[str, object]:
        result = responses.pop(0)
        if isinstance(result, Exception):
            raise result
        return result  # type: ignore[return-value]

    monkeypatch.setattr(cloud_exception_requests, "_guard_cloud_exception_sync_request", sync_request)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.runtime.runner._resolve_guard_sync_auth_context",
        lambda _store: {"sync_url": "https://guard.example/api/guard/receipts/sync"},
    )
    filed = cloud_exception_requests.file_supply_chain_exception_requests(
        object(),  # type: ignore[arg-type]
        [
            {"ecosystem": "pypi", "packageName": "pyyaml", "packageVersion": "6.0.3"},
            {"ecosystem": "pypi", "packageName": "requests", "packageVersion": "2.0.0"},
        ],
    )
    assert [item["request_id"] for item in filed["requests"]] == ["req-1"]  # type: ignore[index, union-attr]
