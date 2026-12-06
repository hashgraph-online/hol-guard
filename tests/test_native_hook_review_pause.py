from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_hook_review_pause as pause


def test_disposition_decodes_bound_resident_plan(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        pause,
        "native_runtime_status",
        lambda **_: SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64)),
    )
    def resident_request(**kwargs: object) -> dict[str, object]:
        request = kwargs["request"]
        assert isinstance(request, dict)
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
    ) == "custom_block"


def test_malformed_plan_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        pause,
        "native_runtime_status",
        lambda **_: SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64)),
    )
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
