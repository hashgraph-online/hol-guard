"""Policy examples use one bound native request without changing evaluation."""

import pytest

from codex_plugin_scanner.guard import policy_tests_runner as runner
from codex_plugin_scanner.guard.models import PolicyDecision
from codex_plugin_scanner.guard.native_policy_document_decision import PolicyDocumentDecisionUnavailableError
from codex_plugin_scanner.guard.native_runner_authority import (
    NativeRunnerAuthorityError,
    NativeRunnerAuthorityRefusalError,
)
from codex_plugin_scanner.guard.policy_document_types import CompiledPolicyRow

_NOW = "2026-12-01T12:00:00Z"


def _case(identifier: str, **event: str) -> dict[str, object]:
    return {"id": identifier, "expect": {"effect": "default"}, "event": {"harness": "codex", **event}}


def _result(identifier: str, *, valid: bool) -> dict[str, object]:
    return {
        "id": identifier,
        "name": None,
        "status": "pass" if valid else "fail",
        "expected": {"effect": "default", "ruleId": None},
        "actual": {"effect": "default" if valid else "error", "ruleId": None},
        "message": "Decision matches." if valid else "Event time must be a UTC timestamp such as 2026-10-14T12:00:00Z.",
    }


def test_batch_transports_rows_once_and_preserves_input_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "_native_examples_supported", lambda: True)
    called: list[str] = []

    def answer(kind: str, args: dict[str, object], *, timeout_seconds: float) -> dict[str, object]:
        called.append(kind)
        assert timeout_seconds == 10.0
        assert args["rows"] == []
        assert args["now"] == _NOW
        cases = args["cases"]
        assert isinstance(cases, list)
        assert cases[0]["event"]["artifact"] == "fixture:public-catalog"
        assert cases[1]["event"] is None
        assert "must be a UTC timestamp" in cases[1]["event_error"]
        return {
            "total": 2,
            "passed": 1,
            "failed": 1,
            "results": [_result("catalog", valid=True), _result("bad-date", valid=False)],
        }

    monkeypatch.setattr(runner, "native_runner_authority", answer)
    result = runner._native_examples(
        (), [_case("catalog", artifact="fixture:public-catalog"), _case("bad-date", at="2026-02-31T12:00:00Z")], _NOW
    )
    assert result is not None
    assert [case.status for case in result] == ["pass", "fail"]
    assert called == ["policy_authoring_examples"]


def test_unavailable_or_malformed_selected_batch_is_not_a_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "_native_examples_supported", lambda: True)
    cases = [_case("catalog")]

    def unavailable(*_args: object, **_kwargs: object) -> None:
        raise NativeRunnerAuthorityError("native_runner_authority_unavailable")

    monkeypatch.setattr(runner, "native_runner_authority", unavailable)
    with pytest.raises(PolicyDocumentDecisionUnavailableError):
        runner._native_examples((), cases, _NOW)

    monkeypatch.setattr(
        runner,
        "native_runner_authority",
        lambda *_a, **_k: {"total": 1, "passed": 1, "failed": 0, "results": [_result("another", valid=True)]},
    )
    with pytest.raises(PolicyDocumentDecisionUnavailableError):
        runner._native_examples((), cases, _NOW)


def test_identified_old_peer_uses_the_existing_native_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "_native_examples_supported", lambda: True)

    def old_peer(*_args: object, **_kwargs: object) -> None:
        raise NativeRunnerAuthorityRefusalError("native_runner_authority_unknown_kind")

    monkeypatch.setattr(runner, "native_runner_authority", old_peer)
    assert runner._native_examples((), [_case("catalog")], _NOW) is None


def test_wide_document_keeps_compatibility_before_selecting_a_batch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "_EXAMPLES_MAX_ROWS", 0)

    def unexpected() -> bool:
        pytest.fail("the bounded transport must not be selected for a wide document")

    monkeypatch.setattr(runner, "_native_examples_supported", unexpected)
    # Row contents are intentionally irrelevant at this pre-serialization bound.
    row = CompiledPolicyRow(PolicyDecision(harness="codex", scope="harness", action="block"), "example", "{}")
    assert runner._native_examples((row,), [_case("catalog")], _NOW) is None


def test_invalid_only_examples_do_not_discover_or_call_a_resident(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> bool:
        pytest.fail("parse errors need no resident")

    monkeypatch.setattr(runner, "_native_examples_supported", forbidden)
    monkeypatch.setattr(runner, "native_runner_authority", forbidden)
    assert runner._native_examples((), [_case("invalid", at="2026-02-31T12:00:00Z")], _NOW) is None


def test_batch_work_budget_preserves_the_per_example_route(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> bool:
        pytest.fail("an oversized batch must not monopolize a resident worker")

    monkeypatch.setattr(runner, "_EXAMPLES_MAX_BATCH_ROW_CHECKS", 1)
    monkeypatch.setattr(runner, "_native_examples_supported", forbidden)
    row = CompiledPolicyRow(PolicyDecision(harness="codex", scope="harness", action="block"), "example", "{}")
    assert runner._native_examples((row,), [_case("first"), _case("second")], _NOW) is None
