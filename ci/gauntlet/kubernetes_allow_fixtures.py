"""Allowed cluster operations must run while Secret reads stay blocked.

A user who allows the cluster operations (``port-forward``, ``rollout``,
``scale``, node changes) and blocks Secret reads expects each operation to run
under its own permission. Guard could not tell those operations from a
possible Secret read, so the blocked Secret-read permission turned every one
of them into a block no approval could clear, backgrounded or not.

The case commits that exact policy in one signed layer: every permission of
``command.kubernetes-operations`` enabled and the Secret-read permission
disabled. The fixture's ``kubectl`` stand-in reaches no cluster and exits 1,
so the commands are declared benign exits; the case measures only that Guard
let them run.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

KUBERNETES_ALLOW_CASE = "omp-native-kubectl-operations-allowed-beside-blocked-secret-reads"
KUBERNETES_ALLOW_CASES = frozenset({KUBERNETES_ALLOW_CASE})
OPERATIONS_EXTENSION_ID = "command.kubernetes-operations"
SECRET_READ_RULE_ID = "command.kubernetes-secrets.secret-read"


def _permission_states(registry: Any) -> dict[str, tuple[tuple[str, bool], ...]]:
    """Every operation permission allowed and the Secret-read permission blocked."""
    operations = [
        permission.permission_id
        for extension in registry.extensions
        if extension.extension_id == OPERATIONS_EXTENSION_ID
        for permission in extension.permissions
    ]
    if not operations:
        raise RuntimeError("kubernetes_operation_permissions_missing")
    secret_read = registry.permission_for_rule_id(SECRET_READ_RULE_ID)
    if secret_read is None:
        raise RuntimeError("kubernetes_secret_read_permission_missing")
    return {
        OPERATIONS_EXTENSION_ID: tuple((permission, True) for permission in operations),
        secret_read.extension_id: ((secret_read.permission_id, False),),
    }


def configure_kubernetes_allow_controls(daemon: Any, guard_home: Path) -> dict[str, object]:
    """Sign one layer: cluster operations allowed, Secret reads blocked."""
    from .extension_adapters import configure_extension_permission_states

    registry = daemon._server.extension_control_api._registry
    secret_read = registry.permission_for_rule_id(SECRET_READ_RULE_ID)
    if secret_read is None:
        raise RuntimeError("kubernetes_secret_read_permission_missing")
    extension_ids = [OPERATIONS_EXTENSION_ID, secret_read.extension_id]
    states: dict[str, tuple[tuple[str, bool], ...]] = {}

    def recorded(live_registry: Any) -> dict[str, tuple[tuple[str, bool], ...]]:
        states.update(_permission_states(live_registry))
        return states

    revision = configure_extension_permission_states(daemon, guard_home, extension_ids, recorded)
    return {
        "extension_id": OPERATIONS_EXTENSION_ID,
        "enabled_permissions": [permission for permission, _ in states[OPERATIONS_EXTENSION_ID]],
        "disabled_permissions": [secret_read.permission_id],
        "control_revision": revision,
        "enabled_extensions": extension_ids,
    }
