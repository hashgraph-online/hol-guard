"""Reviewed extension-permission contracts for blocked-extension Gauntlet cases."""

from __future__ import annotations

import functools
import os
import secrets
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# An unreleased candidate's optional packs are not on GitHub yet. The wheel
# build exports them (HOL_GUARD_BUNDLE_ASSET_OUTPUT) and this names that
# directory, so enabling an optional extension prepares the candidate's own pack.
RELEASE_ASSETS_ENV = "GUARD_GAUNTLET_RELEASE_ASSETS"
# Only the qualification driver sets that variable. A bare `ci.gauntlet run`,
# the documented way to reproduce one case, is started by hand and sets
# nothing, so the same export is also found in the driver's wheel cache.
CACHE_ROOT_ENV = "GUARD_GAUNTLET_CACHE_ROOT"
DEFAULT_CACHE_ROOT = Path.home() / ".cache" / "hol-guard-gauntlet"
RELEASE_ASSETS_DIRECTORY = "release-assets"
PUBLICATION_PREFIX = "extension-data-"


@dataclass(frozen=True)
class ExtensionAdapter:
    """One executable whose disabled permission the runner signs and the oracle verifies."""

    executable: str
    extension_id: str
    rule_id: str
    permission_id: str
    label: str


# The oracle checks native evidence against this table, not against the
# installed catalog, so a catalog that remaps a rule cannot pass silently.
EXTENSION_ADAPTERS = {
    adapter.executable: adapter
    for adapter in (
        ExtensionAdapter(
            "ollama",
            "command.ollama",
            "command.ollama.rm",
            "command.ollama.permission.rm",
            "ollama remove",
        ),
        ExtensionAdapter(
            "gws",
            "command.google-workspace.gws",
            "command.google-workspace.gws.send",
            "command.google-workspace.gws.permission.send",
            "Google Workspace send",
        ),
        ExtensionAdapter(
            "sf",
            "command.salesforce.sf",
            "command.salesforce.sf.delete",
            "command.salesforce.sf.permission.delete",
            "Salesforce delete",
        ),
        ExtensionAdapter(
            "gh",
            "command.github",
            "command.github.delete",
            "command.github.permission.delete-remote",
            "GitHub delete",
        ),
    )
}


def extension_adapter(command: str) -> ExtensionAdapter:
    """Return the reviewed adapter for a single-command blocked-extension case."""
    try:
        words = shlex.split(command)
    except ValueError as error:
        raise ValueError("blocked-extension command is not valid shell syntax") from error
    adapter = EXTENSION_ADAPTERS.get(words[0]) if words else None
    if adapter is None:
        raise ValueError("blocked-extension command has no reviewed extension adapter")
    return adapter


@functools.cache
def _installed_source_sha() -> str | None:
    """The commit the installed native runtime was built from."""
    from ci.native_runtime import probe_installed_pi_output as probe

    try:
        build_sha = probe._probe_native_identity()[2].build_sha
    except Exception:
        # No installed runtime to match a cached export against. The caller
        # falls back to a live fetch, which is correct for a released build.
        return None
    return build_sha if isinstance(build_sha, str) and build_sha else None


def _cache_roots() -> tuple[Path, ...]:
    named = os.environ.get(CACHE_ROOT_ENV)
    roots = [Path(named)] if named else []
    roots.append(DEFAULT_CACHE_ROOT)
    seen: list[Path] = []
    for root in roots:
        if root not in seen:
            seen.append(root)
    return tuple(seen)


def _publishes(directory: Path, sha: str) -> bool:
    """Whether this export holds the publication the installed build asks for."""
    prefix = f"{PUBLICATION_PREFIX}{sha}-"
    return any(child.is_dir() and child.name.startswith(prefix) for child in directory.iterdir())


def _cached_release_assets() -> Path | None:
    """The pack export the driver's wheel cache holds for the installed build.

    The driver builds the candidate's wheel under
    ``<cache root>/wheels/<sha>-<tag>[-dev]`` and keeps the build's exported
    packs beside it. Matching on the installed build SHA means a stale export
    from another candidate is never served.
    """
    sha = _installed_source_sha()
    if sha is None:
        return None
    for root in _cache_roots():
        wheels = root / "wheels"
        if not wheels.is_dir():
            continue
        for store in sorted(wheels.glob(f"{sha}-*")):
            assets = store / RELEASE_ASSETS_DIRECTORY
            if assets.is_dir() and _publishes(assets, sha):
                return assets
    return None


@functools.cache
def _serve_candidate_release_assets() -> None:
    directory = os.environ.get(RELEASE_ASSETS_ENV)
    if directory:
        path = Path(directory)
        if not path.is_dir():
            raise RuntimeError(f"{RELEASE_ASSETS_ENV} is not a directory")
    else:
        path = _cached_release_assets()
        if path is None:
            # A released build fetches its optional packs from GitHub, so a
            # missing export is not an error here.
            return
    from ci.native_runtime.installed_extension_probe_support import serve_release_assets

    serve_release_assets(path)


def _authorize_extension_controls(daemon: Any, guard_home: Path) -> str:
    """Enforce, set the approval-gate password and enroll the control authority."""
    from ci.native_runtime.probe_installed_native_extensions import provision
    from codex_plugin_scanner.guard.approval_gate import update_settings
    from codex_plugin_scanner.guard.config import update_guard_settings

    _serve_candidate_release_assets()
    password = secrets.token_urlsafe(32)
    update_guard_settings(guard_home, {"mode": "enforce"})
    update_settings(
        guard_home,
        {"enabled": True, "new_password": password, "confirm_password": password, "cooldown_seconds": 0},
    )
    store = daemon._server.store
    provision(store)
    # The daemon started before enrollment, so run the installed-release
    # migration its startup would have run against an enrolled authority. That
    # records the pack floor an optional extension's enable is prepared from.
    # Enrollment stays at revision 0, so the control service only picks up the
    # protected authority on an explicit refresh.
    store.migrate_installed_command_pack_authority()
    daemon._server.extension_control_api.refresh()
    return password


@functools.cache
def _required_extension_ids() -> frozenset[str]:
    """Extension ids the catalog marks required, so always enabled."""
    from codex_plugin_scanner.guard.runtime.command_extensions import BUILT_IN_COMMAND_EXTENSION_REGISTRY

    return frozenset(
        extension.extension_id for extension in BUILT_IN_COMMAND_EXTENSION_REGISTRY.extensions if extension.required
    )


def _extension_controls(extension_id: str, permissions: tuple[tuple[str, bool], ...]) -> list[Any]:
    """The controls that enable one extension and set each of its permissions.

    A required extension is already enabled and the runtime refuses a local
    control over its state, so ask only for the permissions. Asking to enable
    it anyway is refused with `immutable_extension`, which no fixture can
    recover from.
    """
    from ci.native_runtime.probe_installed_native_extensions import control
    from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlState, ControlTargetKind

    required = extension_id in _required_extension_ids()
    controls: list[Any] = [] if required else [control(ControlTargetKind.EXTENSION, extension_id, ControlState.ENABLED)]
    controls += [
        control(ControlTargetKind.PERMISSION, permission, ControlState.ENABLED if enabled else ControlState.DISABLED)
        for permission, enabled in permissions
    ]
    if not controls:
        raise RuntimeError(f"{extension_id} is required and no permission control was requested")
    return controls


def _commit_extension_controls(
    daemon: Any, password: str, extension_id: str, permissions: tuple[tuple[str, bool], ...]
) -> int:
    """Commit one signed local-admin layer enabling an extension and setting each permission.

    The commit goes through the daemon's control service, the path an installed
    enable takes, so it prepares the extension's optional pack first.
    """
    from ci.native_runtime.probe_installed_native_extensions import commit_controls

    return commit_controls(
        daemon._server.extension_control_api, password, tuple(_extension_controls(extension_id, permissions))
    )


def configure_extension_controls(
    daemon: Any, guard_home: Path, extension_id: str, *, enabled_permissions: list[str]
) -> int:
    """Enable an extension with every listed permission explicitly allowed."""
    return configure_each_extension_controls(daemon, guard_home, {extension_id: enabled_permissions})[extension_id]


def configure_each_extension_controls(
    daemon: Any, guard_home: Path, enabled_permissions: dict[str, list[str]]
) -> dict[str, int]:
    """Enable several extensions, each with its permissions, in one committed layer.

    Authorizing enrolls the control authority, which only a home still at
    revision 0 accepts; once a layer is committed a second authorization is
    refused with `fixture_not_new`. A case that needs more than one extension
    therefore commits all of them from the single password.

    A commit replaces the stored local-admin layers rather than adding to
    them: `_effective_layers_for_local_mutation` builds the proposed state
    from the mutation's own local layers plus the managed ones. Committing
    one extension at a time would drop the extension committed before it, so
    every extension's controls go into the single layer this commits, and
    each extension reports the revision that layer landed at.
    """
    password = _authorize_extension_controls(daemon, guard_home)
    return _commit_each_extension(daemon, password, enabled_permissions)


def _commit_each_extension(daemon: Any, password: str, enabled_permissions: dict[str, list[str]]) -> dict[str, int]:
    """Commit every extension with its permissions allowed, in one layer."""
    from ci.native_runtime.probe_installed_native_extensions import commit_controls

    controls: list[Any] = []
    for extension_id, permissions in enabled_permissions.items():
        controls += _extension_controls(extension_id, tuple((permission, True) for permission in permissions))
    revision = commit_controls(daemon._server.extension_control_api, password, tuple(controls))
    return {extension_id: revision for extension_id in enabled_permissions}


def configure_each_extension_with_declared_permissions(
    daemon: Any, guard_home: Path, extension_ids: list[str], declared: Callable[[Any, str], list[str]]
) -> tuple[dict[str, list[str]], dict[str, int]]:
    """Enable several extensions, then allow every permission each one declares.

    An optional extension's permissions join the daemon's active catalog only
    once the extension is enabled, so the packaged built-in catalog cannot
    name them. Enable the optional extensions first, read each extension's
    permissions from the live catalog through ``declared``, then commit the
    whole set in one layer. The final layer carries the enables as well, so
    replacing the first one drops nothing.
    """
    from ci.native_runtime.probe_installed_native_extensions import commit_controls

    password = _authorize_extension_controls(daemon, guard_home)
    required = _required_extension_ids()
    enables = [
        control
        for extension_id in extension_ids
        if extension_id not in required
        for control in _extension_controls(extension_id, ())
    ]
    if enables:
        commit_controls(daemon._server.extension_control_api, password, tuple(enables))
    registry = daemon._server.extension_control_api._registry
    permissions = {extension_id: declared(registry, extension_id) for extension_id in extension_ids}
    return permissions, _commit_each_extension(daemon, password, permissions)


def configure_extension_permission_states(
    daemon: Any,
    guard_home: Path,
    extension_ids: list[str],
    states: Callable[[Any], dict[str, tuple[tuple[str, bool], ...]]],
) -> int:
    """Enable several extensions, then set each permission ``states`` reads from the live catalog.

    Like ``configure_each_extension_with_declared_permissions``, but a
    permission may be denied as well as allowed, so one case can allow some
    actions while it blocks others. ``states`` must name every extension in
    ``extension_ids``: the final layer replaces the enabling one.
    """
    from ci.native_runtime.probe_installed_native_extensions import commit_controls

    password = _authorize_extension_controls(daemon, guard_home)
    required = _required_extension_ids()
    enables = [
        control
        for extension_id in extension_ids
        if extension_id not in required
        for control in _extension_controls(extension_id, ())
    ]
    if enables:
        commit_controls(daemon._server.extension_control_api, password, tuple(enables))
    by_extension = states(daemon._server.extension_control_api._registry)
    if set(by_extension) != set(extension_ids):
        raise RuntimeError("permission_states_extension_mismatch")
    controls: list[Any] = []
    for extension_id in extension_ids:
        controls += _extension_controls(extension_id, by_extension[extension_id])
    return commit_controls(daemon._server.extension_control_api, password, tuple(controls))


def configure_extension_permission_denial(daemon: Any, guard_home: Path, adapter: ExtensionAdapter) -> dict[str, Any]:
    """Install a signed synthetic extension control for one denial case.

    An optional extension's permissions join the active catalog only once the
    extension is enabled, so enable it first and then look the permission up.
    """
    password = _authorize_extension_controls(daemon, guard_home)
    _commit_extension_controls(daemon, password, adapter.extension_id, ())
    registry = daemon._server.extension_control_api._registry
    permission = registry.permission_for_rule_id(adapter.rule_id)
    if permission is None or permission.permission_id != adapter.permission_id:
        raise RuntimeError(f"installed extension catalog lacks the reviewed {adapter.rule_id} permission")
    revision = _commit_extension_controls(daemon, password, adapter.extension_id, ((permission.permission_id, False),))
    return {
        "extension_id": adapter.extension_id,
        "rule_id": adapter.rule_id,
        "permission_id": permission.permission_id,
        "permission_state": "disabled",
        "control_revision": revision,
    }
