import pytest

from codex_plugin_scanner.guard import native_hook_review_pause as pause
from codex_plugin_scanner.guard.store import GuardStore
from tests.native_pause_support import native_hook_review_claimed_selection
from tests.test_native_review_reuse_fail_closed import _resolved_allow, _reuse_identity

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
def test_scalar_plan_matches_store_precedence_and_lost_grant_fallback(tmp_path, flags, absent, present):
    inputs = {**_FLAGS, **flags}
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    identity = _reuse_identity(tmp_path)

    def action():
        return native_hook_review_claimed_selection(
            store, **identity, inputs=inputs, claimed_saved_allow_hash=identity["identity"]
        ).disposition

    assert action() == absent
    _resolved_allow(store, str(tmp_path), action="block")
    assert action() == present


def test_malformed_continuation_fails_closed(tmp_path):
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    identity = _reuse_identity(tmp_path)
    for changes in ({"saved_decision": 1}, {"custom_response": None}, {"package_response": "false"}):
        with pytest.raises(pause.NativeHookReviewPauseError, match="unavailable"):
            native_hook_review_claimed_selection(
                store, **identity, inputs={**_FLAGS, **changes}, claimed_saved_allow_hash=identity["identity"]
            )
