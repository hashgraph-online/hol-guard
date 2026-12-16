"""Historical wire framing kept for command-activity diagnostics fixtures."""

# pyright: reportAny=false, reportPrivateUsage=false

from __future__ import annotations

from typing import Final, cast

from codex_plugin_scanner.guard.runtime.command_activity_api_contract import COMMAND_ACTIVITY_API_SCHEMA_VERSION
from codex_plugin_scanner.guard.runtime.command_activity_contract import (
    COMMAND_ACTIVITY_SCHEMA_VERSION,
    CommandProofLevel,
    command_activity_harnesses,
)
from codex_plugin_scanner.guard.runtime.command_extensions import BUILT_IN_COMMAND_EXTENSION_REGISTRY
from codex_plugin_scanner.guard.runtime.command_shadow_evaluation import COMMAND_SHADOW_SCHEMA_VERSION
from codex_plugin_scanner.guard.store import GuardStore
from codex_plugin_scanner.guard.store_command_activity_health_schema import COMMAND_ACTIVITY_HEALTH_SCHEMA_VERSION
from codex_plugin_scanner.guard.store_command_activity_maintenance_schema import (
    COMMAND_ACTIVITY_MAINTENANCE_SCHEMA_VERSION,
)
from codex_plugin_scanner.guard.store_command_activity_privacy import COMMAND_ACTIVITY_DIAGNOSTICS_SCHEMA_VERSION

_ALLOWED_ERROR_CLASSES: Final = (
    "cursor_observer_verify_failed",
    "maintenance_failed",
    "post_record_failed",
    "pre_record_failed",
    "shadow_evaluation_failed",
)


def _allowlists() -> dict[str, object]:
    extensions = BUILT_IN_COMMAND_EXTENSION_REGISTRY.extensions
    return {
        "harnesses": sorted(command_activity_harnesses()),
        "extension_ids": sorted({extension.extension_id for extension in extensions}),
        "rule_ids": sorted({rule.rule_id for extension in extensions for rule in extension.rules}),
        "proof_levels": [level.value for level in CommandProofLevel],
        "error_classes": list(_ALLOWED_ERROR_CLASSES),
    }


def command_activity_diagnostics(store: GuardStore) -> dict[str, object]:
    """Return an allowlisted snapshot without command or opaque identity data."""

    payload = store._native_store_call("command_activity_diagnostics", _allowlists())
    return {
        "schema_version": COMMAND_ACTIVITY_DIAGNOSTICS_SCHEMA_VERSION,
        "schemas": {
            "activity": COMMAND_ACTIVITY_SCHEMA_VERSION,
            "api": COMMAND_ACTIVITY_API_SCHEMA_VERSION,
            "health": COMMAND_ACTIVITY_HEALTH_SCHEMA_VERSION,
            "maintenance": COMMAND_ACTIVITY_MAINTENANCE_SCHEMA_VERSION,
            "shadow": COMMAND_SHADOW_SCHEMA_VERSION,
        },
        **cast(dict[str, object], payload),
    }
