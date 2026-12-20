from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_hook_review_pause as pause


@pytest.mark.parametrize("deadline", [None, 10.5, 12.0])
def test_disposition_decodes_bound_resident_plan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, deadline: float | None
) -> None:
    monkeypatch.setattr(pause, "time", SimpleNamespace(monotonic=lambda: 10.0))
    monkeypatch.setattr(
        pause,
        "native_runtime_status",
        lambda **_: SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64), capabilities=None),
    )

    def resident_request(**kwargs: object) -> dict[str, object]:
        request = kwargs["request"]
        assert isinstance(request, dict)
        assert "include_reuse_fallback" not in request
        assert kwargs["required_feature"] == pause.FEATURE
        assert kwargs["deadline_monotonic"] == (min(deadline, 11.0) if deadline is not None else None)
        return {
            "schema": pause.RESULT_SCHEMA,
            "result": {"request_id": request["request_id"], "action": "custom_block"},
        }

    monkeypatch.setattr(pause, "_resident_request", resident_request)
    assert pause.native_hook_review_pause(
        {
            "custom_blocked": True,
            "policy_binding_valid": True,
            "exact_command_blocked": False,
            "saved_decision": False,
            "custom_response": False,
            "reuse": None,
            "containment_receipt_only": False,
            "package_response": False,
            "retry_peek": False,
        },
        guard_home=tmp_path,
        deadline=deadline,
    ) == pause.PausePlan("custom_block")


def test_cached_only_plan_skips_resident_request_on_a_cold_runtime(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(pause, "time", SimpleNamespace(monotonic=lambda: 10.0))

    def runtime_status(**kwargs: object) -> object:
        assert kwargs == {"deadline_monotonic": 10.05, "cached_only": True}
        return SimpleNamespace(identity=None)

    monkeypatch.setattr(pause, "native_runtime_status", runtime_status)
    monkeypatch.setattr(pause, "_resident_request", lambda **_: pytest.fail("no verified runtime in cache"))

    with pytest.raises(pause.NativeHookReviewPauseError, match="unavailable"):
        pause.native_hook_review_pause(
            {"reuse": "pending"}, guard_home=tmp_path, deadline=10.05, cached_runtime_only=True
        )


def test_confirmed_pending_retry_uses_the_local_planner_if_the_resident_is_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(pause, "time", SimpleNamespace(monotonic=lambda: 10.0))
    monkeypatch.setattr(
        pause,
        "native_runtime_status",
        lambda **_: SimpleNamespace(
            identity=SimpleNamespace(sha256="a" * 64),
            capabilities=SimpleNamespace(features=(pause.FEATURE, pause._CLI_FEATURE)),
        ),
    )
    monkeypatch.setattr(pause, "_resident_request", lambda **_: None)
    monkeypatch.setattr(pause, "native_record_resident_success", lambda *_: pytest.fail("resident is unavailable"))

    def local_plan(feature, command, request, **options):
        assert feature == pause._CLI_FEATURE and command == "hook-review-pause"
        assert options["deadline"] == 10.05
        assert request["reuse"] == "pending"
        return {
            "schema": pause.RESULT_SCHEMA,
            "result": {"request_id": request["request_id"], "action": "saved_decision"},
        }

    monkeypatch.setattr(pause, "runtime_answer", local_plan)
    assert pause.native_hook_review_pause(
        {"reuse": "pending", "saved_decision": True},
        guard_home=tmp_path,
        deadline=10.05,
        cached_runtime_only=True,
    ) == pause.PausePlan("saved_decision")


def test_malformed_plan_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    failures: list[tuple[object, ...]] = []
    monkeypatch.setattr(
        pause,
        "native_runtime_status",
        lambda **_: SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64), capabilities=None),
    )
    monkeypatch.setattr(pause, "native_record_resident_failure", lambda *args, **_kwargs: failures.append(args))
    monkeypatch.setattr(
        pause,
        "_resident_request",
        lambda **_: {
            "schema": pause.RESULT_SCHEMA,
            "request_id": "other",
            "result": {"request_id": "other", "action": "queue"},
        },
    )
    with pytest.raises(pause.NativeHookReviewPauseError, match="unavailable"):
        pause.native_hook_review_pause(
            {
                "custom_blocked": False,
                "policy_binding_valid": True,
                "exact_command_blocked": False,
                "saved_decision": False,
                "custom_response": False,
                "reuse": None,
                "containment_receipt_only": False,
                "package_response": False,
                "retry_peek": False,
            },
            guard_home=tmp_path,
        )
    assert failures == [("a" * 64, tmp_path)]


@pytest.mark.parametrize("expires_during_probe", [False, True])
def test_expired_plan_does_not_start_a_resident_request(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, expires_during_probe: bool
) -> None:
    calls: list[object] = []
    clock = iter([1.0, 2.0] if expires_during_probe else [2.0])
    monkeypatch.setattr(pause, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    monkeypatch.setattr(pause, "native_runtime_status", lambda **_: SimpleNamespace(identity=object()))
    monkeypatch.setattr(pause, "_resident_request", lambda **kwargs: calls.append(kwargs))

    with pytest.raises(pause.NativeHookReviewPauseError, match="unavailable"):
        pause.native_hook_review_pause(
            {
                "custom_blocked": False,
                "policy_binding_valid": True,
                "exact_command_blocked": False,
                "saved_decision": False,
                "custom_response": False,
                "reuse": "pending",
                "containment_receipt_only": False,
                "package_response": False,
                "retry_peek": True,
            },
            guard_home=tmp_path,
            deadline=2.0,
        )
    assert calls == []


@pytest.mark.parametrize("fallback", ["containment", "saved_decision", None])
def test_reuse_fallback_requires_a_non_reuse_action(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fallback: str | None
) -> None:
    feature = "hook-review-pause-reuse-fallback-v1"
    status = SimpleNamespace(
        identity=SimpleNamespace(sha256="a" * 64),
        capabilities=SimpleNamespace(features=(pause.FEATURE, feature)),
    )
    monkeypatch.setattr(pause, "native_runtime_status", lambda **_: status)
    monkeypatch.setattr(pause, "native_record_resident_success", lambda *_a, **_k: None)
    monkeypatch.setattr(pause, "native_record_resident_failure", lambda *_a, **_k: None)

    def resident_request(**kwargs: object) -> dict[str, object]:
        request = kwargs["request"]
        assert isinstance(request, dict) and request["include_reuse_fallback"] is True
        assert kwargs["required_feature"] == feature
        result = {"request_id": request["request_id"], "action": "reuse"}
        if fallback is not None:
            result["without_reuse"] = fallback
        return {"schema": pause.RESULT_SCHEMA, "result": result}

    monkeypatch.setattr(pause, "_resident_request", resident_request)
    if fallback == "containment":
        assert pause.native_hook_review_pause({"reuse": "pending"}, guard_home=tmp_path) == pause.PausePlan(
            "reuse", "containment"
        )
    else:
        with pytest.raises(pause.NativeHookReviewPauseError, match="unavailable"):
            pause.native_hook_review_pause({"reuse": "pending"}, guard_home=tmp_path)
