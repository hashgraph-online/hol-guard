"""One native settings policy display plan, with explicit prior compatibility."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Final

from .config_file_io import ConfigFileTrustError
from .harness_posture import (
    effective_harness_postures,
    harness_posture_status,
    known_harness_ids,
    managed_locks_harness_postures,
    watch_deadline_input,
)
from .native_guard_config import resolve_optional_guard_config
from .protection_posture import VALID_PROTECTION_POSTURES

if TYPE_CHECKING:
    from .config import GuardConfig

SETTINGS_VIEW_FEATURE: Final = "guard-config-settings-view-v1"


def _legacy(config: GuardConfig) -> dict[str, object]:
    from .config import _effective_risk_actions

    return {
        "harness_postures_effective": effective_harness_postures(config),
        "harness_posture_status": harness_posture_status(config),
        "harness_postures_locked": managed_locks_harness_postures(config.managed_locked_settings),
        "risk_actions": _effective_risk_actions(config),
    }


def _validate(result: dict[str, object], config: GuardConfig) -> dict[str, object]:
    from .config import _is_risk_action_map
    from .config_constants import VALID_RISK_ACTION_KEYS

    keys = {
        "baseline",
        "harness_postures_effective",
        "harness_posture_status",
        "harness_postures_locked",
        "risk_actions",
    }
    baseline = result.get("baseline")
    effective = result.get("harness_postures_effective")
    rows = result.get("harness_posture_status")
    locked = result.get("harness_postures_locked")
    risks = result.get("risk_actions")
    harnesses = known_harness_ids()
    if (
        set(result) != keys
        or not isinstance(baseline, str)
        or baseline not in VALID_PROTECTION_POSTURES
        or not isinstance(effective, dict)
        or set(effective) != set(harnesses)
        or not isinstance(rows, list)
        or len(rows) != len(harnesses)
        or type(locked) is not bool
        or not _is_risk_action_map(risks)
        or set(risks) != VALID_RISK_ACTION_KEYS
    ):
        raise ConfigFileTrustError("native_guard_config_invalid")
    overrides = config.harness_postures or {}
    stamps = config.harness_watch_entered_at or {}
    for name, row in zip(harnesses, rows, strict=True):
        override = overrides.get(name)
        if (
            not isinstance(row, dict)
            or set(row) != {"harness", "posture", "override", "inherited", "watch_entered_at"}
            or row["harness"] != name
            or not isinstance(effective[name], str)
            or effective[name] not in VALID_PROTECTION_POSTURES
            or row["posture"] != effective[name]
            or row["override"] != override
            or row["inherited"] is not (override is None)
            or row["watch_entered_at"] != stamps.get(name)
        ):
            raise ConfigFileTrustError("native_guard_config_invalid")
    if locked != managed_locks_harness_postures(config.managed_locked_settings):
        raise ConfigFileTrustError("native_guard_config_invalid")
    # Preserve the old registry ordering even though the wire map is ordered
    # by key. The rows are already in exact contract order.
    return {
        "harness_postures_effective": {name: effective[name] for name in harnesses},
        "harness_posture_status": rows,
        "harness_postures_locked": locked,
        "risk_actions": risks,
    }


def settings_policy_view(config: GuardConfig) -> dict[str, object]:
    from .config import risk_action_config_facts

    overrides = config.harness_postures or {}
    stamps = config.harness_watch_entered_at or {}
    # Hand-built config objects can carry values outside their annotation.
    # Preserve the old per-read error/representation behavior for those.
    if (
        not all(
            isinstance(k, str) and isinstance(v, str) and v in VALID_PROTECTION_POSTURES for k, v in overrides.items()
        )
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in stamps.items())
        or type(config.watch_auto_revert_hours) is not int
        or not -(2**63) <= config.watch_auto_revert_hours < 2**63
        or (config.watch_entered_at is not None and not isinstance(config.watch_entered_at, str))
    ):
        return _legacy(config)
    fields = {
        "facts": risk_action_config_facts(config),
        "postures": {
            "protection_posture": config.protection_posture,
            "mode": config.mode,
            "security_level": config.security_level,
            "harness_postures": dict(overrides),
        },
        "watch": watch_deadline_input(config),
    }
    answer = resolve_optional_guard_config("settings_policy_view", fields, feature=SETTINGS_VIEW_FEATURE)
    return _legacy(config) if answer is None else _validate(answer, config)


def editable_settings_payload(config: GuardConfig) -> dict[str, object]:
    """Return Guard config values that are safe to edit from the local dashboard."""
    return _settings_payload(config, settings_policy_view)


def read_only_cli_settings_payload(config: GuardConfig) -> dict[str, object]:
    """List settings using standalone native reads, not the editable dashboard plan."""
    return _settings_payload(config, _legacy)


def _settings_payload(
    config: GuardConfig, read_policy: Callable[[GuardConfig], dict[str, object]]
) -> dict[str, object]:
    from .config import public_config

    # These raw public maps retain their original coercion and precedence.
    harness_overrides = dict(config.harness_postures or {})
    watch_stamps = dict(config.harness_watch_entered_at or {})
    native_settings = dict(config.native_settings or {})
    policy_view = read_policy(config)
    settings: dict[str, object] = {
        "mode": config.mode,
        "presentation_mode": config.presentation_mode,
        "presentation_mode_explicit": config.presentation_mode_explicit,
        "presentation_schema_version": config.presentation_schema_version,
        "presentation_revision": config.presentation_revision,
        "presentation": {
            "value": config.presentation_mode,
            "source": config.presentation_source,
            "explicit": config.presentation_mode_explicit,
            "writable": True,
            "schema_version": config.presentation_schema_version,
            "revision": config.presentation_revision,
            "diagnostic": config.presentation_diagnostic,
        },
        "presentation_diagnostic": config.presentation_diagnostic,
        "protection_posture": config.protection_posture,
        "protection_posture_explicit": config.protection_posture_explicit,
        "watch_auto_revert_hours": config.watch_auto_revert_hours,
        "harness_postures": harness_overrides,
        "harness_watch_entered_at": watch_stamps,
        **native_settings,
        "harness_postures_effective": policy_view["harness_postures_effective"],
        "harness_posture_status": policy_view["harness_posture_status"],
        "harness_postures_locked": policy_view["harness_postures_locked"],
        "security_level": config.security_level,
        "default_action": config.default_action,
        "unknown_publisher_action": config.unknown_publisher_action,
        "changed_hash_action": config.changed_hash_action,
        "new_network_domain_action": config.new_network_domain_action,
        "subprocess_action": config.subprocess_action,
        "risk_actions": policy_view["risk_actions"],
        "risk_action_overrides": dict(config.risk_actions or {}),
        "harness_risk_actions": dict(config.harness_risk_actions or {}),
        "approval_wait_timeout_seconds": config.approval_wait_timeout_seconds,
        "approval_surface_policy": config.approval_surface_policy,
        "blocked_request_mode": config.blocked_request_mode,
        "approval_browser_delay_seconds": config.approval_browser_delay_seconds,
        "approval_browser_immediate_severity": config.approval_browser_immediate_severity,
        "desktop_notifications": config.desktop_notifications,
        "update_channel": config.update_channel,
        "update_mode": config.update_mode,
        "telemetry": config.telemetry,
        "sync": config.sync,
        "receipt_redaction_level": config.receipt_redaction_level,
        "billing": config.billing,
        "approval_gate": public_config(config.guard_home).to_dict(),
        "context_assistance": config.context_assistance_requested
        if config.context_assistance_requested_available
        else config.context_assistance,
        "context_assistance_diagnostic": config.context_assistance_diagnostic,
        "managed_policy_status": config.managed_policy_status,
        "managed_policy_hash": config.managed_policy_hash,
        "managed_locked_settings": list(config.managed_locked_settings),
        "install_owner": config.install_owner,
    }
    if config.context_assistance_requested_available:
        settings["context_assistance_requested"] = config.context_assistance_requested
    return settings
