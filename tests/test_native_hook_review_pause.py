import pytest

from codex_plugin_scanner.guard import native_hook_review_pause as pause

_FLAGS = {
    "saved_decision": False,
    "custom_response": False,
    "containment_receipt_only": False,
    "package_response": False,
}


@pytest.mark.parametrize(
    ("flags", "absent", "present"),
    [
        ({}, "queue", "reuse"),
        ({"package_response": True}, "package_response", "reuse"),
        ({"containment_receipt_only": True, "package_response": True}, "containment", "reuse"),
        ({"custom_response": True}, "custom_response", "custom_response"),
        ({"saved_decision": True, "custom_response": True}, "saved_decision", "saved_decision"),
    ],
)
def test_scalar_plan_matches_store_precedence_and_lost_grant_fallback(flags, absent, present):
    inputs = {**_FLAGS, **flags}
    assert pause.pause_actions(inputs) == (absent, present)


def test_malformed_continuation_fails_closed():
    for changes in ({"saved_decision": 1}, {"custom_response": None}, {"package_response": "false"}):
        with pytest.raises(pause.NativeHookReviewPauseError, match="unavailable"):
            pause.pause_actions({**_FLAGS, **changes})
