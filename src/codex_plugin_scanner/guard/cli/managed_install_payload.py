"""Public summaries of recorded native and composite harness installations."""

from __future__ import annotations

from collections.abc import Mapping

from ..native_runner_authority import (
    NativeRunnerAuthorityError,
    NativeRunnerAuthorityRefusalError,
    native_runner_authority,
)
from ..setup_contracts import contract_for

_MANIFEST_FIELDS = (
    "config_path",
    "managed_config_path",
    "shim_path",
    "shim_paths",
    "shim_command",
    "shim_commands",
    "mode",
    "surface",
    "surfaces",
)


def _legacy_summary(harness: str, mode: str | None) -> dict[str, object]:
    """Compatibility with residents that only know the older contract operation."""
    summary: dict[str, object] = {}
    protection_contract = contract_for(harness)
    if protection_contract is not None:
        summary["native_hooks"] = protection_contract.native_approval
        summary["browser_fallback"] = protection_contract.browser_fallback
        summary["primary_integration"] = "native_hooks" if protection_contract.native_approval else "browser_fallback"
    if mode == "native-provider-hooks":
        summary["primary_integration"] = "native-provider-hooks"
        summary["coverage_status"] = "limited"
    return summary


def _install_summary(harness: str, mode: str | None) -> dict[str, object]:
    try:
        answer = native_runner_authority(
            "harness_contract_registry",
            {"op": "managed_install_summary", "harness": harness, "manifest_mode": mode},
        )
    except NativeRunnerAuthorityRefusalError as exc:
        if str(exc) != "native_runner_authority_invalid":
            raise
        return _legacy_summary(harness, mode)
    summary = answer.get("summary")
    if not isinstance(summary, dict):
        raise NativeRunnerAuthorityError("native_runner_authority_invalid")
    # Labels are presentation only; no additional keys may overwrite the recorded row.
    return {
        key: summary[key]
        for key in ("native_hooks", "browser_fallback", "primary_integration", "coverage_status")
        if key in summary
    }


def managed_install_payload(managed_install: Mapping[str, object]) -> dict[str, object]:
    """Summarize recorded integration ownership without inventing native Paseo hook support."""
    payload = dict(managed_install)
    harness = str(payload.get("harness") or "")
    manifest = payload.get("manifest")
    mode = manifest.get("mode") if isinstance(manifest, dict) else None
    # No path, invocation or stored record is needed to classify these labels.
    payload.update(_install_summary(harness, mode if isinstance(mode, str) else None))
    if isinstance(manifest, dict):
        for key in _MANIFEST_FIELDS:
            value = manifest.get(key)
            if value is not None:
                payload[key] = value
    return payload
