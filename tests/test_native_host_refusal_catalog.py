"""The native-owned packaged host vocabulary must not broaden refusal framing."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from importlib.resources import files

import pytest

from codex_plugin_scanner.guard.native_approval_errors import (
    FINITE_FAILURE_CODES,
    GENERIC_FAILURE_CODES,
    NATIVE_APPROVAL_ERROR_CODES,
    NATIVE_COMMAND_CONTROL_ERROR_CODES,
    NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES,
    resident_refusal_code,
)
from codex_plugin_scanner.guard.native_refusal_catalog import HOST_REFUSAL_CATALOG, _decode_catalog


def test_exact_historical_vocabulary() -> None:
    assert len(NATIVE_APPROVAL_ERROR_CODES) == 176
    assert len(NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES) == 186
    assert len(NATIVE_COMMAND_CONTROL_ERROR_CODES) == 86
    assert len(GENERIC_FAILURE_CODES) == 9
    assert len(FINITE_FAILURE_CODES) == 450
    for code in FINITE_FAILURE_CODES:
        assert resident_refusal_code({"error": code, "retryable": True}) == code
        assert resident_refusal_code({"error": code, "retryable": False}) == code
        assert resident_refusal_code({"error": code, "retryable": 0}) is None
        assert resident_refusal_code({"error": code, "retryable": True, "extra": "fixture"}) is None


@pytest.mark.parametrize(
    "code",
    [
        "snapshot_digest_invalid",
        "native_workspace_review_authority_expired",
        "native_agent_network_disabled",
        "native_command_control_unknown_arbitrary_suffix",
        "synthetic failure prose",
    ],
)
def test_resident_internal_or_unknown_codes_remain_outside_host_frame(code: str) -> None:
    assert code not in FINITE_FAILURE_CODES
    assert resident_refusal_code({"error": code, "retryable": False}) is None


def test_packaged_catalog_is_digest_bound_and_immutable() -> None:
    raw = files("codex_plugin_scanner").joinpath("guard/contracts/data/runtime/host-refusal-codes.v1.json").read_bytes()
    assert _decode_catalog(raw) == HOST_REFUSAL_CATALOG
    for invalid in (b"{}", raw + b"\n", raw.replace(b"native_approval_failed", b"native_unknown_failure")):
        with pytest.raises(ValueError, match="Invalid packaged native host refusal catalog"):
            _decode_catalog(invalid)
    with pytest.raises(FrozenInstanceError):
        HOST_REFUSAL_CATALOG.approval = frozenset()  # type: ignore[misc]
