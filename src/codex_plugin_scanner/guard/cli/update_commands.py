"""Helpers for updating the installed HOL Guard CLI."""

from __future__ import annotations

import http.client
import importlib
import importlib.metadata
import json
import os
import platform
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import sysconfig
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from pathlib import Path
from urllib.parse import ParseResult, urlparse

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from ... import version as package_version
from ..codex_harness_client import codex_native_hook_state, codex_paths
from ..config import load_guard_config, resolve_guard_home
from ..cursor_hook_ops import cursor_native_hook_state
from ..harness_context import HarnessContext
from ..mdm.contracts import ManagedNetworkPolicy, ManagedPolicy
from ..mdm.network import ManagedNetworkError, managed_urlopen
from ..mdm.policy import load_managed_policy
from ..native_daemon_peer import (
    daemon_refresh_outcome_succeeded as _daemon_refresh_outcome_succeeded,
)
from ..native_daemon_peer import retained_desktop_owner_note, retained_desktop_owner_payload
from ..native_daemon_peer import retained_newer_runtime_payload as _verified_newer_guard_daemon
from ..native_extension import extension_is_current, legacy_omp_extension_is_verified
from ..native_resident_update_lock import (
    NativeResidentUpdateLock,
    NativeResidentUpdateLockError,
    hold_native_resident_update_lock,
)
from ..native_runtime import _bundled_runtime_candidate
from ..redaction import redact_sensitive_text
from ..runtime.command_extensions import BUILT_IN_COMMAND_EXTENSION_REGISTRY
from ..runtime.extension_control_authority import AuthorityHealth
from ..store import GuardStore
from ..updates.update_refresh_program import DAEMON_REFRESH_SCRIPT
from .install_commands import apply_managed_install
from .managed_install_context import managed_install_context as _repair_context_from_managed_install
from .native_managed_update import native_update_repair
from .native_wheel_sources import NativeWheelError, is_alpha_version
from .update_alpha_tag_lookup import build_alpha_liveness_checker
from .update_artifact import (
    TrustedWheelArtifact,
    UpdateArtifactError,
    record_local_wheel_receipt,
    recover_local_wheel_original,
    stage_trusted_wheel,
)
from .update_desktop_apply import (
    desktop_update_status_state,
    finalize_desktop_update_status,
    run_desktop_managed_update,
)
from .update_desktop_core import is_desktop_managed_runtime
from .update_fresh_alpha import confirm_reserved_alpha
from .update_install_verify import verify_installed_distribution
from .update_native_marker import (
    forget_native_wheel_install,
    native_wheel_install_recorded,
    record_native_wheel_install,
)
from .update_native_wheel import (
    bundled_native_runtime_missing,
    github_only_platform,
    install_native_payload,
    native_platform_supported,
    native_runtime_payload,
    plan_native_wheel_update,
    prepare_native_wheel,
    pypi_serves_native_wheel,
    update_command_for,
)
from .update_native_wheel import (
    failure_payload as native_wheel_failure_payload,
)
from .update_opencode import _refresh_opencode_pretool_plugin
from .update_release_candidates import (
    PLAN_UNAVAILABLE_MESSAGE,
    PLAN_UNAVAILABLE_REASON,
    CandidatePlanUnavailableError,
    PublishedReleaseOverview,
    candidate_plan_unavailable,
    published_release_overview,
    select_live_release,
    unavailable_version_check,
)
from .update_repair_notes import attach_repair_notes
from .update_resident_barrier import release_before_post_update_repair, subprocess_failure_summary
from .update_retirement import retire_native_resident_for_home
from .update_stale_daemon import restart_stale_live_daemon
from .update_subprocess import (
    InstalledDistribution,
    TrustedUpdateContext,
    UpdateSubprocessError,
    build_trusted_update_context,
)
from .update_uv_layout import is_uv_tool_environment
from .windows_arm64_python import REASON_CODE as WINDOWS_ARM64_REASON_CODE
from .windows_arm64_python import (
    native_windows_arm64_python,
    wheel_less_dependency_build_failed,
    x64_python_candidates,
    x64_python_route_message,
)

_TRUSTED_UPDATE_FAILURE_MESSAGES = {
    "update_native_resident_lock_failed": (
        "HOL Guard could not establish its native resident update barrier. "
        "The current installation remains active; retry the update when it is idle."
    ),
    "update_native_resident_lock_busy": (
        "HOL Guard could not establish its native resident update barrier because another "
        "native request is still active. Retry the update when it is idle."
    ),
    "update_native_resident_lock_finalize_failed": (
        "HOL Guard updated its package but could not verify the new native runtime. "
        "Retry the update to finish the installation."
    ),
    "update_native_resident_lock_release_failed": (
        "HOL Guard updated its package but could not release its native resident update barrier. "
        "Restart the updater before retrying."
    ),
    "update_native_resident_retirement_failed": (
        "HOL Guard could not safely stop its native resident before updating. "
        "The current installation remains active; retry the update when it is idle."
    ),
    "update_install_inconsistent": (
        "HOL Guard updated its version metadata but not all of its installed files. "
        "Retry the update to finish the installation."
    ),
}

_ALREADY_CURRENT_HINTS = (
    "already at latest version",
    "already up-to-date",
    "nothing to upgrade",
    "is pinned to",
)
_PIPX_LAUNCHER_FAILURE_HINTS = (
    "ModuleNotFoundError: No module named 'pipx'",
    'ModuleNotFoundError: No module named "pipx"',
    "venv for 'hol-guard' was not found",
    'venv for "hol-guard" was not found',
)
_PYPI_PROPAGATION_FAILURE_HINTS = (
    "No matching distribution found for hol-guard==",
    "Could not find a version that satisfies the requirement hol-guard==",
)
_PYPI_PROPAGATION_EXCLUSION_HINTS = (
    "authentication",
    "certificate verify failed",
    "connection error",
    "connection refused",
    "connection reset",
    "could not fetch url",
    "credential",
    "forbidden",
    "invalid index",
    "name or service not known",
    "ssl",
    "temporary failure in name resolution",
    "timed out",
    "timeout",
    "tls",
    "unauthorized",
)
_PYPI_AUTH_STATUS_RE = re.compile(
    r"(?:\b(?:http(?:\s+error)?|status(?:\s+code)?|error:)\s*(?:401|403)\b|"
    r"\b(?:401|403)\s+(?:unauthorized|forbidden)\b)",
    re.IGNORECASE,
)
_PYPI_PROPAGATION_RETRY_DELAY_SECONDS = 2.0
_PYPI_PROPAGATION_RETRY_LIMIT = 1
_PYPI_JSON_URL = "https://pypi.org/pypi/hol-guard/json"
_GITHUB_ALPHA_REFS_URL = "https://api.github.com/repos/hashgraph-online/hol-guard/git/matching-refs/tags/alpha/v"
_PYPI_TIMEOUT_SECONDS = 3.0
_PYPI_RESPONSE_LIMIT_BYTES = 8 * 1024 * 1024
_PYPI_READ_CHUNK_BYTES = 64 * 1024
_PACKAGE_SHIM_REFRESH_TIMEOUT_SECONDS = 30.0
_last_pypi_payload: dict[str, object] | None = None
_release_overview_cache: ContextVar[list[tuple[object, PublishedReleaseOverview]] | None] = ContextVar(
    "guard_update_release_overview_cache", default=None
)
_last_pypi_stable_version: str | None = None
_version_network_policy: ContextVar[ManagedNetworkPolicy | None] = ContextVar(
    "guard_update_version_network_policy",
    default=None,
)
_PACKAGE_SHIM_REFRESH_SCRIPT = """
from __future__ import annotations

import json
import sys
from pathlib import Path

from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.shims import package_shim_status, repair_package_shims


def _resolve_path(value: object) -> Path | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return Path(value).expanduser().resolve()


payload = json.loads(sys.stdin.read())
home_dir = _resolve_path(payload.get("home_dir")) or Path.home().resolve()
guard_home = _resolve_path(payload.get("guard_home")) or (home_dir / ".hol-guard")
context = HarnessContext(
    home_dir=home_dir,
    workspace_dir=_resolve_path(payload.get("workspace_dir")),
    guard_home=guard_home,
)
diagnostic_path = payload.get("diagnostic_path")
if not isinstance(diagnostic_path, str):
    diagnostic_path = ""
before = package_shim_status(context, path_env=diagnostic_path)
repair = None
if before.get("installed_managers"):
    repair = repair_package_shims(context, path_env=diagnostic_path)
after = package_shim_status(context, path_env=diagnostic_path)
print(json.dumps({"before": before, "repair": repair, "after": after}))
""".strip()


def _retire_native_resident_before_update(guard_home: Path) -> bool:
    """Stop shared native state while the installed runtime is still intact."""

    return retire_native_resident_for_home(guard_home)


# The refresh program retires the running daemon, starts the updated one and
# then holds a three second stability window before it reports success, so this
# subprocess has to outlast the start it waits on rather than match it. A
# packaged Windows start is allowed 75 seconds by the native budget
# (`NT_POST_UPDATE_START_TIMEOUT_SECONDS`), and the retirement loop and the
# stability window add eight more on top of the installed runtime's own import
# cost. A subprocess that stops first kills a daemon that was still coming up
# and reports the update as a refresh failure.
# `tests/test_guard_daemon_slow_start.py` pins this against the native budget.
_DAEMON_REFRESH_TIMEOUT_SECONDS = 150.0
_DAEMON_REFRESH_CLEANUP_TIMEOUT_SECONDS = 15.0
_DAEMON_REFRESH_SCRIPT = DAEMON_REFRESH_SCRIPT
_DAEMON_REFRESH_BOOTSTRAP_SCRIPT = """
from codex_plugin_scanner.guard.updates.update_refresh_program import DAEMON_REFRESH_SCRIPT

exec(DAEMON_REFRESH_SCRIPT, {})
""".strip()
_DAEMON_REFRESH_CLEANUP_SCRIPT = """
from __future__ import annotations

import json
import sys
from pathlib import Path

from codex_plugin_scanner.guard.native_daemon_manage import (
    _guard_daemon_pid_is_running,
    clear_guard_daemon_state,
    guard_daemon_retirement_is_complete,
    load_authenticated_guard_daemon_pending_launch,
    retire_all_guard_daemons_for_home,
)
from codex_plugin_scanner.guard.native_daemon_manage import load_authenticated_daemon_state
from codex_plugin_scanner.guard.windows_paths import windows_process_creation_time

payload = json.loads(sys.stdin.read())
guard_home = Path(payload["guard_home"]).expanduser().resolve()
retired = retire_all_guard_daemons_for_home(guard_home)
remaining = []
state = load_authenticated_daemon_state(guard_home)
if isinstance(state, dict):
    state_pid = state.get("pid")
    if isinstance(state_pid, int) and state_pid > 0 and _guard_daemon_pid_is_running(state_pid):
        remaining.append(state_pid)
pending = load_authenticated_guard_daemon_pending_launch(guard_home)
if isinstance(pending, dict):
    pending_pid = pending.get("pid")
    pending_creation_time = pending.get("process_creation_time")
    if (
        isinstance(pending_pid, int)
        and pending_pid > 0
        and isinstance(pending_creation_time, int)
        and windows_process_creation_time(pending_pid) == pending_creation_time
        and _guard_daemon_pid_is_running(pending_pid)
        and pending_pid not in remaining
    ):
        remaining.append(pending_pid)
if remaining or not guard_daemon_retirement_is_complete(guard_home):
    print(json.dumps({"status": "cleanup_failed", "retired": retired, "remaining": remaining}))
    raise SystemExit(1)
clear_guard_daemon_state(guard_home)
print(json.dumps({"status": "cleaned", "retired": retired, "remaining": []}))
""".strip()
_HARNESS_REPAIR_TIMEOUT_SECONDS = 60.0
_HARNESS_REPAIR_SCRIPT = """
from __future__ import annotations

import json
import sys
from pathlib import Path

from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.cli.update_commands import _repair_supported_harnesses_in_process
from codex_plugin_scanner.guard.store import GuardStore


payload = json.loads(sys.stdin.read())
home_dir = Path(payload["home_dir"]).resolve()
guard_home = Path(payload["guard_home"]).resolve()
workspace_value = payload.get("workspace_dir")
workspace_dir = Path(workspace_value).resolve() if isinstance(workspace_value, str) else None
context = HarnessContext(
    home_dir=home_dir,
    workspace_dir=workspace_dir,
    guard_home=guard_home,
    home_override_explicit=bool(payload.get("home_override_explicit")),
)
store = GuardStore(guard_home)
managed_installs, notes = _repair_supported_harnesses_in_process(
    context=context,
    store=store,
    workspace=workspace_value,
    now=str(payload["now"]),
    dry_run=False,
)
print(json.dumps({"managed_installs": managed_installs, "notes": notes}, sort_keys=True))
""".strip()


def _read_direct_url_dir_info(direct_url: dict[str, object] | None) -> dict[str, object]:
    if direct_url is None:
        return {}
    dir_info = direct_url.get("dir_info")
    return dir_info if isinstance(dir_info, dict) else {}


def _authority_blocks_downgrade(
    store: GuardStore | None,
    *,
    guard_home: Path,
    current_version: str,
    candidate_version: str | None,
) -> bool:
    if candidate_version is None:
        return False
    try:
        if Version(candidate_version) >= Version(current_version):
            return False
    except InvalidVersion:
        return False
    authority_store = store or GuardStore(guard_home)
    authority = authority_store.read_extension_control_authority_for_registry(BUILT_IN_COMMAND_EXTENSION_REGISTRY)
    return authority.health is not AuthorityHealth.UNENROLLED


def run_guard_update(
    *,
    dry_run: bool,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    workspace: str | None = None,
    now: str | None = None,
    force_pypi_reinstall: bool = False,
    wheel: str | None = None,
    guard_home: Path | None = None,
    include_alpha: bool = False,
    native_repair_only: bool = False,
) -> tuple[dict[str, object], int]:
    """Run an update while preventing native resident respawn during replacement.

    ``native_repair_only`` reinstalls the current version's native wheel when the bundled runtime is
    missing and never moves to a newer release.
    """

    if dry_run or _is_desktop_managed_runtime():
        return _run_guard_update_unlocked(
            dry_run=dry_run,
            context=context,
            store=store,
            workspace=workspace,
            now=now,
            force_pypi_reinstall=force_pypi_reinstall,
            wheel=wheel,
            guard_home=guard_home,
            include_alpha=include_alpha,
            native_repair_only=native_repair_only,
        )
    if guard_home is not None:
        resolved_guard_home = guard_home.expanduser().resolve()
    elif context is not None:
        resolved_guard_home = context.guard_home.expanduser().resolve()
    else:
        resolved_guard_home = resolve_guard_home()
    try:
        with hold_native_resident_update_lock(
            resolved_guard_home,
            initial_executable=_bundled_runtime_candidate(),
        ) as resident_update_lock:
            result = _run_guard_update_unlocked(
                dry_run=dry_run,
                context=context,
                store=store,
                workspace=workspace,
                now=now,
                force_pypi_reinstall=force_pypi_reinstall,
                wheel=wheel,
                guard_home=guard_home,
                include_alpha=include_alpha,
                native_repair_only=native_repair_only,
                resident_update_lock=resident_update_lock,
            )
            if resident_update_lock.active:
                payload, _exit_code = result
                try:
                    _ = resident_update_lock.publish_runtime_digest(_bundled_runtime_candidate())
                except NativeResidentUpdateLockError as error:
                    if _should_publish_runtime_digest(payload):
                        payload["status"] = "failed"
                        payload["changed"] = True
                        payload["reason_code"] = error.reason_code
                        payload["message"] = _TRUSTED_UPDATE_FAILURE_MESSAGES.get(
                            error.reason_code,
                            "HOL Guard could not safely establish its native resident update barrier.",
                        )
                        _exit_code = 1
                resident_update_lock.release()
                result = payload, _exit_code
            return result
    except NativeResidentUpdateLockError as error:
        reason_code = error.reason_code
        payload: dict[str, object] = {
            "installer": "desktop" if _is_desktop_managed_runtime() else _installer_kind(),
            "dry_run": dry_run,
            "status": "failed",
            "changed": False,
            "reason_code": reason_code,
            "message": _TRUSTED_UPDATE_FAILURE_MESSAGES.get(
                reason_code,
                "HOL Guard could not safely establish its native resident update barrier.",
            ),
        }
        return payload, 1


def bundled_native_runtime_report() -> dict[str, object] | None:
    """Doctor's view of the runtime shipped inside the package; ``None`` when Desktop owns it."""

    if _is_desktop_managed_runtime():
        return None
    return native_runtime_payload(
        bundled_native_runtime_missing(),
        platform_supported=native_platform_supported(),
        version=_current_version(),
        installer=_installer_kind(),
    )


def repair_native_runtime_if_missing(
    *,
    context: HarnessContext | None,
    store: GuardStore | None,
    workspace: str | None,
    now: str | None,
    guard_home: Path | None,
) -> tuple[dict[str, object], int] | None:
    """Install this version's native wheel when PyPI delivered only the pure wheel.

    Returns ``None`` when there is nothing to repair here: the runtime is bundled, this platform has
    no native wheel, HOL Guard Desktop owns the runtime, or the package did not come from an index
    (source, VCS, and local wheel installs keep their own workflow).
    """

    if _is_desktop_managed_runtime() or not bundled_native_runtime_missing() or not native_platform_supported():
        return None
    direct_url = _direct_url_payload()
    if direct_url is not None:
        if guard_home is not None:
            home = guard_home.expanduser().resolve()
        elif context is not None:
            home = context.guard_home.expanduser().resolve()
        else:
            home = resolve_guard_home()
        # A native wheel this updater installed is recorded and can be reinstalled; other direct installs cannot.
        local_archive_install = _local_archive_install_payload(direct_url) or {}
        if not native_wheel_install_recorded(
            home,
            archive_sha256=_direct_url_archive_sha256(direct_url),
            archive_path=_optional_text(local_archive_install.get("path")),
            installed_version=_current_version(),
        ):
            return None
    return run_guard_update(
        dry_run=False,
        context=context,
        store=store,
        workspace=workspace,
        now=now,
        guard_home=guard_home,
        native_repair_only=True,
    )


def _run_guard_update_unlocked(
    *,
    dry_run: bool,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    workspace: str | None = None,
    now: str | None = None,
    force_pypi_reinstall: bool = False,
    wheel: str | None = None,
    guard_home: Path | None = None,
    include_alpha: bool = False,
    native_repair_only: bool = False,
    resident_update_lock: NativeResidentUpdateLock | None = None,
) -> tuple[dict[str, object], int]:
    installer = "desktop" if _is_desktop_managed_runtime() else _installer_kind()
    payload: dict[str, object] = {
        "installer": installer,
        "dry_run": dry_run,
    }
    managed_policy_state = load_managed_policy()
    managed_update_blocked = managed_policy_state.status != "absent" and (
        managed_policy_state.policy is None or managed_policy_state.policy.update.owner == "mdm"
    )
    if managed_update_blocked:
        payload.update(
            {
                "status": "skipped",
                "changed": False,
                "reason_code": "mdm_update_owned",
                "message": "HOL Guard updates are managed by the organization.",
            }
        )
        return payload, 0
    managed_policy = managed_policy_state.policy
    network_policy = managed_policy.network if managed_policy is not None else ManagedNetworkPolicy()
    # Without an organization policy the downloads below use the unmanaged transport, which goes direct
    # when the OS proxy lookup cannot answer. That lookup needs the native runtime, so a strict one would
    # stop an install without a runtime from ever downloading it.
    transport_policy = managed_policy.network if managed_policy is not None else None
    configured_index_url = managed_policy.update.index_url if managed_policy is not None else None
    if not network_policy.allow_public_registries and configured_index_url is None:
        payload.update(
            {
                "status": "blocked",
                "changed": False,
                "reason_code": "update_source_unconfigured",
                "message": "HOL Guard update requires an organization-configured package source.",
            }
        )
        return payload, 1
    requested_wheel_path, requested_wheel_error = _resolve_requested_wheel_path(wheel)
    if requested_wheel_error is not None:
        payload["status"] = "failed"
        payload["changed"] = False
        payload["reason_code"] = "update_artifact_invalid"
        payload["error"] = requested_wheel_error
        payload["message"] = "HOL Guard update failed before the installer started."
        return payload, 1
    if requested_wheel_path is not None:
        payload["requested_wheel"] = str(requested_wheel_path)
    if guard_home is not None:
        resolved_guard_home = guard_home.expanduser().resolve()
    elif context is not None:
        resolved_guard_home = context.guard_home.expanduser().resolve()
    else:
        resolved_guard_home = resolve_guard_home()
    daemon_refresh_required = context is not None and (resolved_guard_home / "daemon-state.json").is_file()
    if context is not None:
        trusted_workspace = context.workspace_dir
    elif workspace:
        trusted_workspace = Path(workspace).expanduser()
    else:
        trusted_workspace = Path.cwd()
    if installer == "desktop":
        return run_desktop_managed_update(
            payload,
            dry_run=dry_run,
            include_alpha=include_alpha,
            force_pypi_reinstall=force_pypi_reinstall,
            requested_wheel_path=requested_wheel_path,
            context=context,
            store=store,
            workspace=workspace,
            now=now,
            network_policy=network_policy,
            daemon_refresh_required=daemon_refresh_required,
        )
    try:
        update_context = build_trusted_update_context(
            guard_home=resolved_guard_home,
            workspace_dir=trusted_workspace,
            installer_kind=installer,
            source_url=configured_index_url,
            source_kind="managed_index" if configured_index_url is not None else "pypi",
            proxy_mode=network_policy.proxy_mode,
            proxy_url=network_policy.proxy_url,
            ca_bundle_path=network_policy.ca_bundle_path,
        )
    except UpdateSubprocessError as error:
        return _trusted_update_failure(payload, error)
    payload["trusted_update"] = _trusted_update_public_payload(update_context)
    try:
        installed_distribution = update_context.query_distribution()
    except UpdateSubprocessError as error:
        return _trusted_update_failure(payload, error)
    current_version = installed_distribution.version
    direct_url = installed_distribution.direct_url
    local_source_install = _local_source_install_payload(direct_url)
    local_archive_install = _recover_local_archive_install(
        _local_archive_install_payload(direct_url),
        direct_url=direct_url,
        guard_home=resolved_guard_home,
        installed_version=current_version,
    )
    vcs_install = _vcs_install_payload(direct_url)
    native_install_recorded = local_archive_install is not None and native_wheel_install_recorded(
        resolved_guard_home,
        archive_sha256=_direct_url_archive_sha256(direct_url),
        archive_path=_optional_text(local_archive_install.get("path")),
        installed_version=current_version,
    )
    payload["current_version"] = current_version
    if direct_url is not None:
        payload["direct_url"] = _public_direct_url_payload(direct_url)
        is_editable = bool(_read_direct_url_dir_info(direct_url).get("editable"))
        payload["editable_install"] = is_editable
        if local_source_install is not None:
            payload["source_install"] = local_source_install
        if local_archive_install is not None:
            payload["archive_install"] = local_archive_install
        if vcs_install is not None:
            payload["vcs_install"] = vcs_install
        if is_editable and requested_wheel_path is None:
            payload["status"] = "skipped"
            payload["changed"] = False
            payload["error"] = (
                "Automatic update is disabled for editable installs. Re-run your local install workflow instead."
            )
            return payload, 0
        if (
            local_source_install is not None
            and bool(local_source_install.get("path_exists"))
            and not force_pypi_reinstall
            and requested_wheel_path is None
        ):
            payload["status"] = "skipped"
            payload["changed"] = False
            payload["error"] = (
                "Automatic update is disabled for local source installs. Re-run your local install workflow instead."
            )
            return payload, 0
        if (
            local_archive_install is not None
            and str(local_archive_install.get("archive_type") or "") == "wheel"
            and not force_pypi_reinstall
            and requested_wheel_path is None
            and not native_install_recorded
        ):
            payload["status"] = "skipped"
            payload["changed"] = False
            published = (
                "hol-guard update --alpha --force-pypi-reinstall"
                if include_alpha
                else ("hol-guard update --force-pypi-reinstall")
            )
            if bool(local_archive_install.get("path_exists")):
                payload["error"] = (
                    "Automatic update is disabled for local wheel installs. "
                    f"Re-run `{_local_archive_update_hint(local_archive_install)}` "
                    f"or your local install workflow instead, or run `{published}` to move to the published release."
                )
            else:
                payload["error"] = (
                    "Automatic update is disabled for local wheel installs when the original wheel file is gone. "
                    "Pass a new wheel with `hol-guard update --wheel <wheel-or-directory>`, "
                    f"run `{published}` to move to the published release, "
                    "or re-run your local install workflow instead."
                )
            payload["published_update_command"] = published
            return payload, 0
        if local_source_install is not None and not bool(local_source_install.get("path_exists")):
            payload["recovery_source_install"] = True
    version_check = _version_check_payload(
        current_version,
        source_kind=update_context.source.public_name,
        network_policy=transport_policy,
        include_alpha=include_alpha,
    )
    if requested_wheel_path is None and not native_repair_only and candidate_plan_unavailable(version_check):
        payload.update(
            {
                "version_check": version_check,
                "status": "blocked",
                "changed": False,
                "reason_code": PLAN_UNAVAILABLE_REASON,
                "message": PLAN_UNAVAILABLE_MESSAGE,
            }
        )
        return payload, 1
    # A same-version runtime repair installs nothing newer, so the latest release's Python floor does not apply.
    if requested_wheel_path is None and not native_repair_only and _python_runtime_blocks_update(version_check):
        payload.update(
            {
                "version_check": version_check,
                "status": "blocked",
                "changed": False,
                "python_update_required": True,
                "message": _python_runtime_block_message(version_check),
            }
        )
        return payload, 1
    use_pypi = force_pypi_reinstall or _should_upgrade_from_pypi(
        current_version=current_version,
        version_check=version_check,
        vcs_install=vcs_install,
        local_source_install=local_source_install,
    )
    target_version = None
    if version_check.get("update_available") is True:
        latest_version = version_check.get("latest_version")
        if isinstance(latest_version, str) and latest_version.strip():
            target_version = latest_version.strip()
            use_pypi = True
    if native_repair_only:
        target_version = None
        use_pypi = False
    # Only public package-index installs (or native wheels this updater installed) can be repaired from a
    # release; an organization-configured index stays the only package source.
    runtime_missing = (
        configured_index_url is None
        and vcs_install is None
        and local_source_install is None
        and (local_archive_install is None or native_install_recorded)
        and bundled_native_runtime_missing()
    )
    runtime_platform_supported = native_platform_supported()
    native_wheel_plan = (
        plan_native_wheel_update(
            include_alpha=include_alpha,
            current_version=current_version,
            target_version=target_version,
            runtime_missing=runtime_missing,
            platform_supported=runtime_platform_supported,
            # Intel macOS wheels stay on PyPI until a later release; use PyPI whenever it has this host's wheel.
            github_only=github_only_platform()
            and not (
                target_version is not None
                and not is_alpha_version(target_version)
                and pypi_serves_native_wheel(target_version, network_policy=transport_policy)
            ),
            reinstall=force_pypi_reinstall,
        )
        if requested_wheel_path is None and configured_index_url is None
        else None
    )
    if native_repair_only and native_wheel_plan is None:
        payload.update(
            {
                "status": "current",
                "changed": False,
                "resulting_version": current_version,
                "native_runtime": native_runtime_payload(
                    runtime_missing,
                    platform_supported=runtime_platform_supported,
                    version=current_version,
                    installer=installer,
                ),
                "message": "The native runtime needs no repair.",
            }
        )
        return payload, 0
    native_wheel_download = None
    if native_wheel_plan is not None and not dry_run:
        try:
            native_wheel_download, native_wheel_note = prepare_native_wheel(
                native_wheel_plan,
                network_policy=transport_policy,
            )
        except NativeWheelError as error:
            native_wheel_failure_payload(payload, error, version=native_wheel_plan.version, installer=installer)
            return payload, 1
        if native_wheel_download is None:
            # A soft repair failure leaves the install alone rather than running another installer.
            _append_payload_note(payload, native_wheel_note)
            payload["status"] = "current"
            payload["changed"] = False
            payload["resulting_version"] = current_version
            payload["message"] = (
                native_wheel_note
                if native_wheel_plan.reason == "upgrade" and native_wheel_note
                else already_current_update_message(version_check)
            )
            return payload, 0
        else:
            requested_wheel_path = native_wheel_download.path
    trusted_wheel: TrustedWheelArtifact | None = None
    if requested_wheel_path is not None:
        try:
            trusted_wheel = stage_trusted_wheel(
                requested_wheel_path,
                neutral_cwd=update_context.neutral_cwd,
            )
        except UpdateArtifactError as error:
            return _trusted_update_failure(payload, UpdateSubprocessError(error.reason_code))
        finally:
            if native_wheel_download is not None:
                native_wheel_download.cleanup()
        if native_wheel_download is not None and (
            trusted_wheel.sha256 != native_wheel_download.sha256
            or Version(trusted_wheel.version) != Version(native_wheel_download.version)
        ):
            return _trusted_update_failure(
                payload,
                UpdateSubprocessError("update_artifact_identity_changed"),
                trusted_wheel=trusted_wheel,
            )
    downgrade_candidate = trusted_wheel.version if trusted_wheel is not None else target_version
    if _authority_blocks_downgrade(
        store,
        guard_home=resolved_guard_home,
        current_version=current_version,
        candidate_version=downgrade_candidate,
    ):
        if trusted_wheel is not None:
            trusted_wheel.cleanup()
        payload.update(
            {
                "status": "blocked",
                "changed": False,
                "reason_code": "extension_control_authority_downgrade_blocked",
                "message": "HOL Guard cannot downgrade while extension-control authority is active.",
            }
        )
        return payload, 1
    wheel_version = (
        trusted_wheel.version
        if trusted_wheel is not None
        else native_wheel_plan.version
        if native_wheel_plan is not None
        else None
    )
    wheel_flags = _wheel_install_flags(
        wheel_version,
        current_version,
        native_repair=wheel is None and native_wheel_plan is not None,
    )
    command = _update_command(
        installer,
        use_pypi=use_pypi,
        target_version=target_version,
        wheel_path=requested_wheel_path
        if requested_wheel_path is not None or native_wheel_plan is None
        else Path(f"hol_guard-{native_wheel_plan.version}-py3-none-<platform>.whl"),
        wheel_flags=wheel_flags,
    )
    execution_display_command = _update_command(
        installer,
        use_pypi=use_pypi,
        target_version=target_version,
        wheel_path=trusted_wheel.staged_path if trusted_wheel is not None else None,
        wheel_flags=wheel_flags,
    )
    try:
        execution_command = update_context.build_installer_command(execution_display_command)
    except UpdateSubprocessError as error:
        return _trusted_update_failure(payload, error, trusted_wheel=trusted_wheel)
    if force_pypi_reinstall:
        payload["recovery_reinstall"] = True
    payload.update(
        {
            "command": command,
            "retry_command": _safe_update_retry_command(
                None if native_wheel_plan is not None else requested_wheel_path,
                include_alpha=include_alpha,
            ),
            "binary_diagnostics": _binary_diagnostics(command, installer),
            "version_check": version_check,
        }
    )
    if native_wheel_plan is not None:
        alpha_release = is_alpha_version(native_wheel_plan.version)
        payload["upgrade_source"] = "github_alpha_release" if alpha_release else "github_release"
        payload["release_channel"] = "alpha" if alpha_release else "stable"
        payload["native_wheel_reason"] = native_wheel_plan.reason
        if native_wheel_plan.reason == "repair":
            payload["recovery_reinstall"] = True
        if trusted_wheel is not None:
            payload["wheel_sha256"] = trusted_wheel.sha256
            payload["wheel_version"] = trusted_wheel.version
    elif requested_wheel_path is not None:
        payload["upgrade_source"] = "local_wheel"
        if trusted_wheel is not None:
            payload["wheel_sha256"] = trusted_wheel.sha256
            payload["wheel_version"] = trusted_wheel.version
    else:
        payload["upgrade_source"] = update_context.source.public_name
        if include_alpha:
            payload["release_channel"] = "alpha"
    if runtime_missing and runtime_platform_supported and native_wheel_plan is not None:
        payload["native_runtime"] = native_runtime_payload(
            True, platform_supported=runtime_platform_supported, version=current_version, installer=installer
        )
    already_current = (
        requested_wheel_path is None
        and native_wheel_plan is None
        and not force_pypi_reinstall
        and version_check.get("update_available") is False
        and str(version_check.get("status") or "") == "current"
        and local_source_install is None
        and (local_archive_install is None or native_install_recorded)
        and vcs_install is None
    )
    if dry_run:
        if already_current:
            payload["status"] = "current"
            payload["changed"] = False
            payload["resulting_version"] = current_version
            payload["message"] = already_current_update_message(version_check)
            if trusted_wheel is not None:
                trusted_wheel.cleanup()
            return payload, 0
        payload["status"] = "planned"
        payload["changed"] = False
        payload["message"] = _planned_update_message(
            version_check=version_check,
            use_pypi=use_pypi,
            wheel_path=requested_wheel_path,
        )
        if native_wheel_plan is not None:
            payload["message"] = (
                f"Would install the native wheel for {native_wheel_plan.version} from its GitHub release. "
                f"Run `{update_command_for(native_wheel_plan.version)}` to apply."
            )
        if trusted_wheel is not None:
            trusted_wheel.cleanup()
        return payload, 0
    if already_current:
        payload["status"] = "current"
        payload["changed"] = False
        payload["resulting_version"] = current_version
        payload["message"] = already_current_update_message(version_check)
        newer_runtime = (
            _verified_newer_guard_daemon(context.guard_home, minimum_version=current_version) if context else None
        )
        if newer_runtime is not None:
            payload["daemon_refresh"] = newer_runtime
            payload["runtime_artifact_owner"] = "newer_runtime"
            _append_payload_note(
                payload,
                "Kept newer-runtime package shims and harness hooks unchanged.",
            )
            return payload, 0
        # Skip force-reinstall/upgrade noise when PyPI already reports current.
        release_before_post_update_repair(resident_update_lock, _bundled_runtime_candidate())
        if context is not None and not restart_stale_live_daemon(
            payload,
            guard_home=context.guard_home,
            current_version=current_version,
            refresh=lambda: refresh_guard_daemon_after_update(
                context, update_context=update_context, minimum_version=current_version
            ),
            note=_append_payload_note,
        ):
            return payload, 1
        if payload.get("runtime_artifact_owner") == "newer_runtime":
            return payload, 0
        package_shims, package_shim_note = _refresh_package_shims_after_update(
            context=context,
            dry_run=dry_run,
            update_context=update_context,
        )
        if package_shims is not None:
            payload["package_shims"] = package_shims
        _append_payload_note(payload, package_shim_note)
        repaired_installs, repair_notes = _repair_supported_harnesses(
            context=context,
            store=store,
            workspace=workspace,
            now=now,
            dry_run=dry_run,
            update_context=update_context,
        )
        attach_repair_notes(payload, repair_notes)
        if repaired_installs:
            payload["managed_installs"] = repaired_installs
            if len(repaired_installs) == 1:
                payload["managed_install"] = repaired_installs[0]
        return payload, 0
    if native_repair_only and trusted_wheel is not None and Version(trusted_wheel.version) == Version(current_version):
        # Same version: add the runtime files rather than reinstall the package this process is running from.
        try:
            trusted_wheel.revalidate()
            install_native_payload(trusted_wheel.staged_path)
        except UpdateArtifactError as error:
            return _trusted_update_failure(
                payload, UpdateSubprocessError(error.reason_code), trusted_wheel=trusted_wheel
            )
        except NativeWheelError as error:
            trusted_wheel.cleanup()
            native_wheel_failure_payload(payload, error, version=current_version, installer=installer)
            return payload, 1
        trusted_wheel.cleanup()
        runtime_restored = not bundled_native_runtime_missing()
        payload.update(
            {
                "status": "updated" if runtime_restored else "failed",
                "changed": runtime_restored,
                "return_code": 0 if runtime_restored else 1,
                "resulting_version": current_version,
                "native_runtime": native_runtime_payload(
                    not runtime_restored, version=current_version, installer=installer
                ),
                "message": "Installed the native runtime from the GitHub release."
                if runtime_restored
                else "The native runtime is still missing after the repair.",
            }
        )
        return payload, 0 if runtime_restored else 1
    active_command = execution_command
    active_display_command = command
    attempted_force_retry = False

    def finish_update(result: tuple[dict[str, object], int]) -> tuple[dict[str, object], int]:
        return result

    attempted_pipx_recovery = False
    propagation_retries = 0
    installer_execution_started = False
    native_resident_retirement_attempted = False
    while True:
        try:
            if trusted_wheel is not None:
                trusted_wheel.revalidate()
            if not native_resident_retirement_attempted:
                native_resident_retirement_attempted = True
                if not _retire_native_resident_before_update(resolved_guard_home):
                    return finish_update(
                        _trusted_update_failure(
                            payload,
                            UpdateSubprocessError("update_native_resident_retirement_failed"),
                            trusted_wheel=trusted_wheel,
                        )
                    )
            installer_execution_started = True
            result = update_context.run(active_command)
        except UpdateArtifactError as error:
            return finish_update(
                _trusted_update_failure(
                    payload,
                    UpdateSubprocessError(error.reason_code),
                    trusted_wheel=trusted_wheel,
                    retain_trusted_wheel=installer_execution_started,
                )
            )
        except UpdateSubprocessError as error:
            return finish_update(
                _trusted_update_failure(
                    payload,
                    error,
                    trusted_wheel=trusted_wheel,
                    retain_trusted_wheel=installer_execution_started,
                )
            )
        payload["command"] = active_display_command
        payload["stdout"] = _normalize_output_text(result.stdout)
        payload["stderr"] = _normalize_output_text(result.stderr)
        payload["return_code"] = result.returncode
        if result.output_limited:
            return finish_update(
                _trusted_update_failure(
                    payload,
                    UpdateSubprocessError("update_installer_output_limit"),
                    trusted_wheel=trusted_wheel,
                    retain_trusted_wheel=installer_execution_started,
                )
            )
        importlib.invalidate_caches()
        try:
            payload["resulting_version"] = _current_version_from_subprocess(update_context)
        except UpdateSubprocessError as error:
            return finish_update(
                _trusted_update_failure(
                    payload,
                    error,
                    trusted_wheel=trusted_wheel,
                    retain_trusted_wheel=installer_execution_started,
                )
            )
        initial_version_check = payload.get("version_check")
        resulting_version = str(payload.get("resulting_version") or current_version)
        if result.returncode != 0:
            installer_output = _installer_output_text(payload.get("stdout"), payload.get("stderr"))
            if (
                installer == "pipx"
                and not attempted_pipx_recovery
                and _contains_any(installer_output, _PIPX_LAUNCHER_FAILURE_HINTS)
            ):
                pip_display_command = _update_command(
                    "pip",
                    use_pypi=trusted_wheel is None,
                    target_version=target_version,
                    wheel_path=requested_wheel_path if trusted_wheel is not None else None,
                    wheel_flags=wheel_flags,
                )
                pip_execution_display_command = _update_command(
                    "pip",
                    use_pypi=trusted_wheel is None,
                    target_version=target_version,
                    wheel_path=trusted_wheel.staged_path if trusted_wheel is not None else None,
                    wheel_flags=wheel_flags,
                )
                try:
                    active_command = update_context.build_python_pip_command(pip_execution_display_command)
                except UpdateSubprocessError as error:
                    return _trusted_update_failure(payload, error, trusted_wheel=trusted_wheel)
                attempted_pipx_recovery = True
                active_display_command = pip_display_command
                payload["installer_recovery"] = "trusted_python_pip"
                continue
            if requested_wheel_path is None and _is_pypi_propagation_failure(installer_output):
                if propagation_retries < _PYPI_PROPAGATION_RETRY_LIMIT:
                    propagation_retries += 1
                    payload["propagation_retries"] = propagation_retries
                    time.sleep(_PYPI_PROPAGATION_RETRY_DELAY_SECONDS)
                    continue
                payload["status"] = "deferred"
                payload["changed"] = False
                payload["reason_code"] = "update_release_propagating"
                payload["message"] = (
                    "The newest HOL Guard release is still reaching PyPI. "
                    "Your current installation remains active; try the update again shortly."
                )
                payload.pop("retry_command", None)
                return payload, 0
            if native_windows_arm64_python() and wheel_less_dependency_build_failed(installer_output):
                payload["status"] = "blocked"
                payload["changed"] = False
                payload["reason_code"] = WINDOWS_ARM64_REASON_CODE
                payload["message"] = x64_python_route_message(installer, x64_python_candidates())
                payload.pop("retry_command", None)
                if trusted_wheel is not None:
                    _retain_local_wheel_staging(payload)
                return finish_update((payload, 1))
            conflict_message = _dependency_conflict_message(
                installer_output,
            )
            if conflict_message:
                payload["status"] = "blocked"
                payload["changed"] = False
                payload["dependency_conflict"] = True
                payload["message"] = conflict_message
                payload.pop("retry_command", None)
                if trusted_wheel is not None:
                    _retain_local_wheel_staging(payload)
                return finish_update((payload, 1))
            payload["status"] = "failed"
            payload["changed"] = False
            payload["reason_code"] = "update_installer_failed"
            payload["message"] = "HOL Guard update failed."
            if trusted_wheel is not None:
                _retain_local_wheel_staging(payload)
            return finish_update((payload, 1))
        if trusted_wheel is not None:
            try:
                if Version(resulting_version) != Version(trusted_wheel.version):
                    return finish_update(
                        _trusted_update_failure(
                            payload,
                            UpdateSubprocessError("update_version_mismatch"),
                            trusted_wheel=trusted_wheel,
                            retain_trusted_wheel=installer_execution_started,
                        )
                    )
            except InvalidVersion:
                return finish_update(
                    _trusted_update_failure(
                        payload,
                        UpdateSubprocessError("update_version_output_invalid"),
                        trusted_wheel=trusted_wheel,
                        retain_trusted_wheel=installer_execution_started,
                    )
                )
        if trusted_wheel is not None and native_wheel_plan is not None:
            record_native_wheel_install(
                resolved_guard_home,
                version=resulting_version,
                sha256=trusted_wheel.sha256,
                staged_path=trusted_wheel.staged_path,
            )
            trusted_wheel.cleanup()
            payload["native_runtime"] = native_runtime_payload(
                bundled_native_runtime_missing(), version=resulting_version, installer=installer
            )
        elif trusted_wheel is not None:
            # A wheel the user supplied replaces any wheel this updater installed earlier.
            forget_native_wheel_install(resolved_guard_home)
            _record_verified_local_wheel_receipt(
                payload,
                update_context=update_context,
                trusted_wheel=trusted_wheel,
                guard_home=resolved_guard_home,
                installed_version=resulting_version,
            )
        post_version_check = _version_check_payload(
            resulting_version,
            source_kind=update_context.source.public_name,
            network_policy=network_policy,
            include_alpha=include_alpha,
        )
        payload["post_version_check"] = post_version_check
        payload["version_check"] = _merge_version_checks(
            initial_version_check,
            post_version_check,
            resulting_version,
        )
        payload["status"] = _success_status(payload)
        payload["changed"] = _version_changed(current_version, resulting_version) or payload["status"] == "updated"
        if (
            not attempted_force_retry
            and not force_pypi_reinstall
            and requested_wheel_path is None
            and payload.get("status") == "stale"
            and _is_stale_install(payload)
        ):
            target_version = None
            active_version_check = payload.get("version_check")
            if isinstance(active_version_check, dict):
                latest = active_version_check.get("latest_version")
                if isinstance(latest, str) and latest.strip():
                    target_version = latest.strip()
            retry_command = _update_command(installer, use_pypi=True, target_version=target_version)
            if retry_command != active_display_command:
                attempted_force_retry = True
                active_display_command = retry_command
                try:
                    active_command = update_context.build_installer_command(retry_command)
                except UpdateSubprocessError as error:
                    return finish_update(_trusted_update_failure(payload, error, trusted_wheel=trusted_wheel))
                payload["upgrade_source"] = update_context.source.public_name
                continue
        break
    conflict_message = _dependency_conflict_message(
        _installer_output_text(payload.get("stdout"), payload.get("stderr")),
    )
    if payload.get("status") == "stale" and conflict_message:
        payload["status"] = "blocked"
        payload["dependency_conflict"] = True
        payload["message"] = conflict_message
        payload.pop("retry_command", None)
    if candidate_plan_unavailable(payload.get("version_check")):
        payload.pop("retry_command", None)
        stale_retry_command = ""
    else:
        stale_retry_command = "" if payload.get("status") == "blocked" else _stale_retry_command(payload)
    if stale_retry_command:
        payload["retry_command"] = stale_retry_command
    if payload.get("status") != "blocked":
        payload["message"] = _success_message(
            status=str(payload["status"]),
            current_version=current_version,
            resulting_version=resulting_version,
            version_check=payload.get("version_check"),
            retry_command=stale_retry_command,
        )
        if payload["status"] == "updated" and payload.get("native_wheel_reason") == "repair":
            payload["message"] = f"Installed the HOL Guard {resulting_version} native runtime from its GitHub release."
    notes = _success_notes(payload)
    if notes:
        payload["notes"] = [*_payload_notes(payload), *notes]
    finalization_exit_code = 0
    if resident_update_lock is not None and resident_update_lock.active and _should_publish_runtime_digest(payload):
        # A refreshed daemon may issue native requests immediately. Publish the
        # installed executable identity before releasing the barrier so a
        # pre-update client cannot revive the old resident.
        try:
            _ = resident_update_lock.publish_runtime_digest(_bundled_runtime_candidate())
            resident_update_lock.release()
        except NativeResidentUpdateLockError as error:
            reason_code = error.reason_code
            if resident_update_lock.active:
                try:
                    resident_update_lock.release()
                except NativeResidentUpdateLockError as release_error:
                    reason_code = release_error.reason_code
            payload["status"] = "failed"
            payload["reason_code"] = reason_code
            payload["message"] = _TRUSTED_UPDATE_FAILURE_MESSAGES.get(
                reason_code,
                "HOL Guard could not safely establish its native resident update barrier.",
            )
            payload["changed"] = True
            finalization_exit_code = 1
    release_before_post_update_repair(resident_update_lock, _bundled_runtime_candidate())
    daemon_refresh: dict[str, object] | None = None
    if context is not None:
        daemon_refresh, daemon_refresh_note = refresh_guard_daemon_after_update(
            context,
            update_context=update_context,
            minimum_version=resulting_version,
        )
        if daemon_refresh is not None:
            payload["daemon_refresh"] = daemon_refresh
        _append_payload_note(payload, daemon_refresh_note)
    newer_runtime_owns_artifacts = (
        isinstance(daemon_refresh, dict)
        and daemon_refresh.get("status") == "retained_newer_runtime"
        and daemon_refresh.get("runtime_verified") is True
    )
    if newer_runtime_owns_artifacts:
        payload["runtime_artifact_owner"] = "newer_runtime"
        _append_payload_note(
            payload,
            "Deferred package shim and harness hook repair to the verified newer runtime.",
        )
    elif payload.get("changed") is True or payload.get("status") == "current":
        package_shims, package_shim_note = _refresh_package_shims_after_update(
            context=context,
            dry_run=dry_run,
            update_context=update_context,
        )
        if package_shims is not None:
            payload["package_shims"] = package_shims
        _append_payload_note(payload, package_shim_note)
    if not newer_runtime_owns_artifacts:
        repaired_installs, repair_notes = _repair_supported_harnesses(
            context=context,
            store=store,
            workspace=workspace,
            now=now,
            dry_run=dry_run,
            update_context=update_context,
        )
        attach_repair_notes(payload, repair_notes)
        if repaired_installs:
            payload["managed_installs"] = repaired_installs
            if len(repaired_installs) == 1:
                payload["managed_install"] = repaired_installs[0]
    if context is not None:
        daemon_refresh_succeeded = _daemon_refresh_outcome_succeeded(
            daemon_refresh,
            allow_not_running=True,
        )
        if daemon_refresh_required and not daemon_refresh_succeeded:
            payload.update(
                {
                    "status": "failed",
                    "reason_code": "update_daemon_refresh_failed",
                    "message": "HOL Guard was updated, but its daemon could not be restarted safely.",
                }
            )
            return finish_update((payload, 1))
    return finish_update((payload, finalization_exit_code))


def _record_verified_local_wheel_receipt(
    payload: dict[str, object],
    *,
    update_context: TrustedUpdateContext,
    trusted_wheel: TrustedWheelArtifact,
    guard_home: Path,
    installed_version: str,
) -> None:
    """Delete staging only after installed PEP 610 metadata binds the exact wheel."""

    try:
        trusted_wheel.revalidate()
        installed_distribution = update_context.query_distribution()
    except (UpdateArtifactError, UpdateSubprocessError):
        _retain_local_wheel_staging(
            payload,
            "Retained the private staged wheel because the installed local-wheel provenance could not be verified.",
        )
        return
    archive_install = _local_archive_install_payload(installed_distribution.direct_url)
    archive_sha256 = _direct_url_archive_sha256(installed_distribution.direct_url)
    staged_path_value = archive_install.get("path") if isinstance(archive_install, dict) else None
    try:
        versions_match = (
            Version(installed_distribution.version) == Version(installed_version) == Version(trusted_wheel.version)
        )
    except InvalidVersion:
        versions_match = False
    if (
        not versions_match
        or not isinstance(staged_path_value, str)
        or Path(staged_path_value) != trusted_wheel.staged_path
        or archive_sha256 != trusted_wheel.sha256
    ):
        _retain_local_wheel_staging(
            payload,
            "Retained the private staged wheel because installed PEP 610 metadata did not bind the exact artifact.",
        )
        return
    try:
        record_local_wheel_receipt(
            trusted_wheel,
            guard_home=guard_home,
            installed_version=installed_version,
        )
    except UpdateArtifactError:
        _retain_local_wheel_staging(
            payload,
            "Retained the private staged wheel because its local-source receipt could not be persisted.",
        )
        return
    payload["local_wheel_receipt"] = "recorded"
    trusted_wheel.cleanup()


def _retain_local_wheel_staging(payload: dict[str, object], note: str | None = None) -> None:
    payload["local_wheel_receipt"] = "staging_retained"
    _append_payload_note(
        payload,
        note or "Retained the private staged wheel because installer completion could not be verified conclusively.",
    )


def _normalize_output_text(value: str) -> str:
    return redact_sensitive_text(value.strip())


def _trusted_update_failure(
    payload: dict[str, object],
    error: UpdateSubprocessError,
    *,
    trusted_wheel: TrustedWheelArtifact | None = None,
    retain_trusted_wheel: bool = False,
) -> tuple[dict[str, object], int]:
    if trusted_wheel is not None:
        if retain_trusted_wheel:
            _retain_local_wheel_staging(payload)
        else:
            trusted_wheel.cleanup()
    payload.update(
        {
            "status": "failed",
            "changed": False,
            "reason_code": error.reason_code,
            "error": error.reason_code,
            "message": _TRUSTED_UPDATE_FAILURE_MESSAGES.get(
                error.reason_code,
                "HOL Guard update could not complete in its trusted maintenance environment.",
            ),
        }
    )
    return payload, 1


def _current_version_from_subprocess(update_context: TrustedUpdateContext) -> str:
    """Return the validated post-install version from one trusted probe."""

    return verify_installed_distribution(update_context)


def _trusted_update_public_payload(context: TrustedUpdateContext) -> dict[str, object]:
    return {
        "python": str(context.python.canonical_path),
        "python_sha256": context.python.sha256,
        "installer": str(context.installer.canonical_path) if context.installer is not None else "python-module-pip",
        "installer_sha256": context.installer.sha256 if context.installer is not None else context.python.sha256,
        "installer_interpreters": [
            {"path": str(identity.canonical_path), "sha256": identity.sha256}
            for identity in context.installer_interpreters
        ],
        "source": context.source.public_name,
        "source_fingerprint": context.source.fingerprint,
        "cwd": str(context.neutral_cwd),
        "environment_mode": "minimal",
    }


def _string_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _payload_notes(payload: dict[str, object]) -> list[str]:
    return _string_list(payload.get("notes"))


def _append_payload_note(payload: dict[str, object], note: str | None) -> None:
    if note is None or not note.strip():
        return
    payload["notes"] = [*_payload_notes(payload), note]


def _shell_command(command: list[str]) -> str:
    if os.name == "nt":
        return subprocess.list2cmdline(command)
    return shlex.join(command)


def _account_free_path(path: str) -> str:
    """``path`` with the user's home directory written as ``~``.

    The install-surface diagnostics are facts a reader pastes into an issue or
    a support request, and an install under the home directory spells out the
    account name of whoever ran it. Unlike the manual install command in the
    native runtime report, nothing here is meant to be run, so there is no
    shell that has to expand the result and the same spelling works on every
    platform: ``~`` names the home directory to a reader without naming the
    account. A path outside the home directory, and a host that will not name
    a home at all, are left exactly as they are.
    """

    if not path:
        return path
    try:
        home = Path.home()
    except Exception:
        return path
    # A caller may hand us a resolved path while the home directory is reached
    # through a symlink, so the account name only disappears when the resolved
    # home is a candidate prefix too.
    candidates: list[str] = []
    for candidate in (home, _resolved_home(home)):
        if candidate is None:
            continue
        spelling = str(candidate).rstrip("/\\")
        if spelling and spelling not in candidates:
            candidates.append(spelling)
    if not candidates:
        return path
    # Windows paths differ from their home prefix in case and separator alone,
    # so compare normalised and slice the spelling that matched. ``normcase``
    # leaves redundant separators in place, so ``/home//harriet-example/bin``
    # would miss the prefix and keep the account name; the lexically collapsed
    # spelling is tried as well so that path is redacted too.
    spellings = [path]
    collapsed = os.path.normpath(path)
    if collapsed != path:
        spellings.append(collapsed)
    for spelling in spellings:
        normalised = os.path.normcase(spelling)
        for candidate in candidates:
            normalised_home = os.path.normcase(candidate)
            if normalised == normalised_home:
                return "~"
            for separator in ("/", "\\"):
                prefix = normalised_home + os.path.normcase(separator)
                if normalised.startswith(prefix):
                    return "~" + separator + spelling[len(prefix) :]
    return path


def _resolved_home(home: Path) -> Path | None:
    try:
        return home.resolve()
    except Exception:
        return None


def _binary_diagnostics(command: list[str], installer: str) -> dict[str, object]:
    resolved_binary = shutil.which("hol-guard")
    installer_binary = command[0] if command else ""
    expected_script_dir = _expected_script_dir(installer_binary, installer)
    path_status = "unknown"
    if resolved_binary is None:
        path_status = "not_on_path"
    elif installer == "pipx":
        path_status = "pipx_shim_detected"
    elif installer == "uv":
        path_status = "uv_tool_shim_detected"
    elif expected_script_dir is not None and _script_dir(resolved_binary) == expected_script_dir:
        path_status = "matches_installer"
    else:
        path_status = "path_mismatch"
    return {
        "resolved_hol_guard": _account_free_path(resolved_binary) if resolved_binary is not None else None,
        "installer_binary": _account_free_path(installer_binary),
        "expected_script_dir": (
            _account_free_path(str(expected_script_dir)) if expected_script_dir is not None else None
        ),
        "path_status": path_status,
    }


def _expected_script_dir(installer_binary: str, installer: str) -> Path | None:
    if installer != "pip" or not installer_binary:
        return None
    try:
        scripts_dir = sysconfig.get_path("scripts")
    except Exception:
        scripts_dir = None
    if scripts_dir:
        return _directory_path(scripts_dir)
    return _script_dir(installer_binary)


def build_guard_install_surface_payload() -> dict[str, object]:
    if _is_desktop_managed_runtime():
        return {
            "installer": "desktop",
            "binary_diagnostics": {
                "resolved_hol_guard": _account_free_path(str(Path(sys.executable).resolve())),
                "installer_binary": None,
                "expected_script_dir": None,
                "path_status": "bundled",
            },
        }
    installer = _installer_kind()
    return {
        "installer": installer,
        "binary_diagnostics": _binary_diagnostics(_update_command(installer, use_pypi=False), installer),
    }


def _script_dir(path: str) -> Path:
    return _directory_path(Path(path).expanduser().parent)


def _directory_path(path: str | Path) -> Path:
    directory = Path(path).expanduser()
    if not directory.is_absolute():
        directory = Path.cwd() / directory
    return directory.absolute()


def _output_lines(value: str) -> list[str]:
    return [line.strip() for line in value.splitlines() if line.strip()]


def _should_publish_runtime_digest(payload: dict[str, object]) -> bool:
    """Publish only after a successful installer, including same-version repairs."""

    return payload.get("return_code") == 0 and payload.get("status") in {"current", "stale", "updated"}


def _success_status(payload: dict[str, object]) -> str:
    current_version = str(payload.get("current_version") or "").strip()
    resulting_version = str(payload.get("resulting_version") or "").strip()
    versions_known = (
        bool(current_version)
        and bool(resulting_version)
        and current_version not in {"", "unknown"}
        and resulting_version not in {"", "unknown"}
    )
    is_local_wheel = str(payload.get("upgrade_source") or "") in {
        "local_wheel",
        "github_alpha_release",
        "github_release",
    }
    versions_differ = versions_known and current_version != resulting_version
    versions_equal = versions_known and current_version == resulting_version
    still_behind_pypi = (not is_local_wheel) and _is_stale_install(payload)

    if versions_differ:
        # Partial upgrades that remain behind PyPI stay "stale".
        return "stale" if still_behind_pypi else "updated"
    if still_behind_pypi:
        # Same resulting version while PyPI has a newer release (pin / no-op upgrade).
        return "stale"
    if versions_equal:
        check = payload.get("version_check")
        if (
            not is_local_wheel
            and candidate_plan_unavailable(check)
            and isinstance(check, dict)
            and isinstance(check.get("attempted_latest_version"), str)
        ):
            return "stale"
        # Same version after install is "current" unless this was an explicit repair/reinstall.
        if payload.get("recovery_reinstall") is True or payload.get("recovery_source_install") is True:
            return "updated"
        return "current"
    output_text = str(payload.get("stdout") or "").lower() + "\n" + str(payload.get("stderr") or "").lower()
    if any(hint in output_text for hint in _ALREADY_CURRENT_HINTS):
        return "current"
    if "requirement already satisfied: hol-guard" in output_text or "hol-guard is already installed" in output_text:
        return "current"
    return "updated"


def _is_stale_install(payload: dict[str, object]) -> bool:
    version_check = payload.get("version_check")
    return isinstance(version_check, dict) and version_check.get("update_available") is True


def _version_changed(current_version: str, resulting_version: str) -> bool:
    return (
        bool(current_version)
        and bool(resulting_version)
        and current_version != "unknown"
        and resulting_version != "unknown"
        and current_version != resulting_version
    )


def _merge_version_checks(
    initial_version_check: object,
    post_version_check: object,
    resulting_version: str,
) -> dict[str, object]:
    if isinstance(post_version_check, dict) and candidate_plan_unavailable(post_version_check):
        if isinstance(initial_version_check, dict) and initial_version_check.get("update_available") is True:
            intended = initial_version_check.get("latest_version")
            if isinstance(intended, str) and intended:
                return {**post_version_check, "attempted_latest_version": intended}
        return post_version_check
    if isinstance(post_version_check, dict) and post_version_check.get("update_available") is not None:
        return post_version_check
    if isinstance(initial_version_check, dict):
        merged = dict(initial_version_check)
        latest_version = merged.get("latest_version")
        if isinstance(latest_version, str) and latest_version.strip() and resulting_version not in {"", "unknown"}:
            try:
                if Version(resulting_version) >= Version(latest_version.strip()):
                    merged["update_available"] = False
                    merged["status"] = "current"
                    merged["current_version"] = resulting_version
            except InvalidVersion:
                pass
        return merged
    if isinstance(post_version_check, dict):
        return post_version_check
    return {
        "source": "pypi",
        "status": "unavailable",
        "current_version": None,
        "latest_version": None,
        "update_available": None,
    }


def _stale_retry_command(payload: dict[str, object]) -> str:
    if str(payload.get("upgrade_source") or "") == "local_wheel":
        return ""
    version_check = payload.get("version_check")
    if isinstance(version_check, dict) and version_check.get("update_available") is True:
        return _shell_command(["hol-guard", "update"])
    retry_command = payload.get("retry_command")
    if isinstance(retry_command, str) and retry_command.strip():
        return retry_command.strip()
    command = payload.get("command")
    if isinstance(command, list) and command:
        return _shell_command(command)
    return ""


def _safe_update_retry_command(wheel_path: Path | None, *, include_alpha: bool = False) -> str:
    command = ["hol-guard", "update"]
    if include_alpha:
        command.append("--alpha")
    if wheel_path is not None:
        command.extend(["--wheel", str(wheel_path)])
    return _shell_command(command)


def _success_message(
    *,
    status: str,
    current_version: str,
    resulting_version: str,
    version_check: object = None,
    retry_command: str = "",
) -> str:
    if status == "blocked":
        return "HOL Guard update is blocked by incompatible package dependencies."
    if status == "stale":
        if candidate_plan_unavailable(version_check) and isinstance(version_check, dict):
            attempted_version = version_check.get("attempted_latest_version")
            if isinstance(attempted_version, str):
                return (
                    f"HOL Guard is still at {resulting_version}; the attempted update to {attempted_version} "
                    "did not change it, and the latest release could not be rechecked."
                )
        latest_version = None
        if isinstance(version_check, dict):
            latest = version_check.get("latest_version")
            if isinstance(latest, str) and latest.strip():
                latest_version = latest.strip()
        installed_version = resulting_version or current_version
        if latest_version and installed_version not in {"", "unknown"}:
            message = f"HOL Guard {installed_version} is behind PyPI {latest_version} after the update attempt."
        else:
            message = "HOL Guard is behind the latest PyPI release."
        if retry_command:
            return f"{message} Run: {retry_command}"
        return message
    if status == "current":
        return already_current_update_message(version_check if isinstance(version_check, dict) else None)
    if status == "updated" and current_version == resulting_version:
        return "HOL Guard source was repaired successfully."
    if (
        current_version
        and resulting_version
        and current_version != "unknown"
        and resulting_version != "unknown"
        and current_version != resulting_version
    ):
        return f"Updated HOL Guard from {current_version} to {resulting_version}."
    return "HOL Guard update completed successfully."


def _planned_update_message(
    *,
    version_check: dict[str, object],
    use_pypi: bool,
    wheel_path: Path | None = None,
) -> str:
    if wheel_path is not None:
        return "Review the planned local wheel install command before updating."
    if use_pypi:
        if version_check.get("update_available") is True:
            latest_version = version_check.get("latest_version")
            if isinstance(latest_version, str) and latest_version.strip():
                return f"Review the planned PyPI install command to update to {latest_version.strip()}."
        return "Review the planned PyPI install command to repair the install source."
    return "Review the planned installer command before updating."


def _success_notes(payload: dict[str, object]) -> list[str]:
    if str(payload.get("status") or "") not in {"current", "updated"}:
        return []
    return _output_lines(str(payload.get("stderr") or ""))


def _version_check_payload(
    current_version: str,
    *,
    source_kind: str = "pypi",
    network_policy: ManagedNetworkPolicy | None = None,
    include_alpha: bool = False,
) -> dict[str, object]:
    policy_token = _version_network_policy.set(network_policy)
    cache_token = _release_overview_cache.set([])
    try:
        return _version_check_payload_scoped(current_version, source_kind=source_kind, include_alpha=include_alpha)
    except CandidatePlanUnavailableError:
        return unavailable_version_check(current_version, source_kind)
    finally:
        _release_overview_cache.reset(cache_token)
        _version_network_policy.reset(policy_token)


def _version_check_payload_scoped(
    current_version: str,
    *,
    source_kind: str,
    include_alpha: bool,
) -> dict[str, object]:
    if source_kind != "pypi":
        return {
            "source": source_kind,
            "status": "source_managed",
            "current_version": current_version,
            "latest_version": None,
            "update_available": None,
        }
    latest_version = _latest_alpha_version_from_pypi(current_version) if include_alpha else _latest_version_from_pypi()
    reserved_alpha: str | None = None
    if include_alpha and latest_version is not None:
        latest_version, reserved_alpha = _confirm_reserved_alpha(latest_version)
    if latest_version is None:
        return {
            "source": "pypi",
            "status": "unavailable",
            "current_version": current_version,
            "latest_version": None,
            "update_available": None,
        }
    update_available = _is_newer_version(latest_version, current_version)
    if update_available is None:
        return {
            "source": "pypi",
            "status": "unavailable",
            "current_version": current_version,
            "latest_version": latest_version,
            "update_available": None,
        }
    required_python_requirements = _latest_version_python_requirements(latest_version)
    runtime_python = _runtime_python_version()
    if update_available and not _python_requirements_satisfied(required_python_requirements, runtime_python):
        compatible_version = _latest_compatible_release_version(
            current_version,
            runtime_python,
            include_alpha=include_alpha,
        )
        if compatible_version is not None:
            return {
                "source": "pypi",
                **({"release_channel": "alpha"} if include_alpha else {}),
                "status": "stale",
                "current_version": current_version,
                "latest_version": compatible_version,
                "update_available": True,
                "pypi_latest_version": latest_version,
                "pypi_latest_python_incompatible": True,
                "pypi_latest_required_python": _format_python_requirements(required_python_requirements),
                "runtime_python": runtime_python,
            }
        return {
            "source": "pypi",
            **({"release_channel": "alpha"} if include_alpha else {}),
            "status": "python_incompatible",
            "current_version": current_version,
            "latest_version": latest_version,
            "update_available": True,
            "required_python": _format_python_requirements(required_python_requirements),
            "runtime_python": runtime_python,
        }
    return {
        "source": "pypi",
        **({"release_channel": "alpha"} if include_alpha else {}),
        "status": "stale" if update_available else "current",
        "current_version": current_version,
        "latest_version": latest_version,
        "update_available": update_available,
        **({"reserved_alpha_version": reserved_alpha} if reserved_alpha else {}),
    }


def _latest_version_from_pypi() -> str | None:
    global _last_pypi_payload, _last_pypi_stable_version
    request = urllib.request.Request(_PYPI_JSON_URL, headers={"Accept": "application/json"})
    deadline = time.monotonic() + _PYPI_TIMEOUT_SECONDS
    try:
        with managed_urlopen(
            request,
            timeout=_PYPI_TIMEOUT_SECONDS,
            policy=_version_network_policy.get(),
        ) as response:
            raw_payload = _read_bounded_pypi_response(response, deadline=deadline)
            if len(raw_payload) > _PYPI_RESPONSE_LIMIT_BYTES:
                return _cached_pypi_latest_version()
            payload = json.loads(raw_payload.decode("utf-8"))
    except (
        ManagedNetworkError,
        OSError,
        TimeoutError,
        urllib.error.URLError,
        http.client.IncompleteRead,
        json.JSONDecodeError,
        UnicodeDecodeError,
    ):
        return _cached_pypi_latest_version()
    overview = _pypi_release_overview(payload)
    version = _stable_version_from_pypi_payload(payload, overview=overview)
    if isinstance(payload, dict) and (overview.newest_stable is not None or overview.newest_alpha is not None):
        _last_pypi_payload = payload
    if version is not None:
        _last_pypi_stable_version = version
    return version if version is not None else _cached_pypi_latest_version()


def _pypi_release_overview(payload: object) -> PublishedReleaseOverview:
    cached = _release_overview_cache.get()
    if cached is not None and cached and cached[0][0] is payload:
        return cached[0][1]
    overview = published_release_overview(payload)
    if cached is not None:
        cached[:] = [(payload, overview)]
    return overview


def _stable_version_from_pypi_payload(
    payload: object, *, overview: PublishedReleaseOverview | None = None
) -> str | None:
    """Return the newest stable release in a PyPI payload, or ``None``.

    ``info.version`` can name a pre-release when the newest PyPI upload is an
    alpha, so stable-channel consumers must reject pre-releases there and fall
    back to scanning the ``releases`` map.
    """

    if not isinstance(payload, dict):
        return None
    info = payload.get("info")
    if isinstance(info, dict):
        version = info.get("version")
        if isinstance(version, str) and version.strip():
            try:
                if not Version(version.strip()).is_prerelease:
                    return version.strip()
            except InvalidVersion:
                pass
    return (overview or _pypi_release_overview(payload)).newest_stable


def _cached_pypi_latest_version() -> str | None:
    """Return the last observed stable PyPI release when a fresh lookup fails.

    A transient PyPI outage must not flip ``update_available`` back to
    unavailable between polls; the last good stable version keeps the stable
    channel as consistent as the alpha channel, which already reads the cached
    payload. Tracking the version separately means an alpha-only response
    cannot displace the stable fallback.
    """

    return _last_pypi_stable_version


def _latest_alpha_version_from_pypi(current_version: str) -> str | None:
    """Return the newest non-yanked stable release or alpha whose GitHub tag is still live."""
    _ = current_version
    _ = _latest_version_from_pypi()
    return _pypi_release_overview(_last_pypi_payload).newest_live(_alpha_liveness_checker())


def _confirm_reserved_alpha(latest_version: str) -> tuple[str, str | None]:
    global _last_pypi_payload
    policy = _version_network_policy.get()
    confirmation = confirm_reserved_alpha(
        _last_pypi_payload,
        latest_version,
        reserved_lookup=lambda published: _newest_reserved_alpha_version(latest_pypi=published),
        published_alpha_lookup=lambda payload: _pypi_release_overview(payload).newest_alpha,
        opener=lambda request: managed_urlopen(request, timeout=_PYPI_TIMEOUT_SECONDS, policy=policy),
        read_bounded=_read_bounded_pypi_response,
        timeout=_PYPI_TIMEOUT_SECONDS,
        network_errors=(ManagedNetworkError,),
    )
    _last_pypi_payload = confirmation.payload
    return confirmation.version, confirmation.reserved_alpha


def _alpha_liveness_checker(network_policy: ManagedNetworkPolicy | None = None) -> Callable[[str], bool]:
    """Build a fail-closed ``alpha/v<version>`` tag check for one selection walk."""

    policy = network_policy if network_policy is not None else _version_network_policy.get()
    return build_alpha_liveness_checker(
        opener=lambda request: managed_urlopen(request, timeout=_PYPI_TIMEOUT_SECONDS, policy=policy),
        read_bounded=_read_bounded_pypi_response,
        timeout=_PYPI_TIMEOUT_SECONDS,
    )


def already_current_update_message(version_check: Mapping[str, object] | None) -> str:
    if not version_check:
        return "HOL Guard is already current."
    latest = version_check.get("latest_version")
    reserved = version_check.get("reserved_alpha_version")
    if (
        isinstance(latest, str)
        and latest.strip()
        and isinstance(reserved, str)
        and reserved.strip()
        and _is_newer_version(reserved.strip(), latest.strip()) is True
    ):
        return (
            f"HOL Guard is already current on PyPI ({latest.strip()}). "
            f"GitHub reserved {reserved.strip()}, but that alpha is not published yet."
        )
    return "HOL Guard is already current."


def select_reserved_alpha_version(refs: object, *, latest_pypi: str | None) -> str | None:
    """Return the newest reserved alpha on the same series as the live PyPI alpha."""

    if not isinstance(refs, list):
        return None
    latest_base: str | None = None
    latest_text = latest_pypi.strip() if isinstance(latest_pypi, str) else ""
    if latest_text:
        try:
            latest_base = Version(latest_text).base_version
        except InvalidVersion:
            latest_base = None
    candidates: list[tuple[Version, str]] = []
    for item in refs:
        if not isinstance(item, dict):
            continue
        ref = item.get("ref")
        if not isinstance(ref, str) or not ref.startswith("refs/tags/alpha/v"):
            continue
        version_text = ref.removeprefix("refs/tags/alpha/v")
        try:
            parsed_version = Version(version_text)
        except InvalidVersion:
            continue
        if parsed_version.pre is None or parsed_version.pre[0] != "a":
            continue
        if latest_base is not None and parsed_version.base_version != latest_base:
            continue
        candidates.append((parsed_version, version_text))
    if not candidates:
        return None
    newest = max(candidates, key=lambda candidate: candidate[0])[1]
    if latest_text and _is_newer_version(newest, latest_text) is not True:
        return None
    return newest


def _newest_reserved_alpha_version(*, latest_pypi: str | None) -> str | None:
    request = urllib.request.Request(
        _GITHUB_ALPHA_REFS_URL,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "hol-guard-update",
        },
    )
    deadline = time.monotonic() + _PYPI_TIMEOUT_SECONDS
    try:
        with managed_urlopen(
            request,
            timeout=_PYPI_TIMEOUT_SECONDS,
            policy=_version_network_policy.get(),
        ) as response:
            raw_payload = _read_bounded_pypi_response(response, deadline=deadline)
            payload = json.loads(raw_payload.decode("utf-8"))
    except (
        ManagedNetworkError,
        OSError,
        TimeoutError,
        urllib.error.URLError,
        http.client.IncompleteRead,
        json.JSONDecodeError,
        UnicodeDecodeError,
    ):
        return None
    return select_reserved_alpha_version(payload, latest_pypi=latest_pypi)


def _read_bounded_pypi_response(response: object, *, deadline: float) -> bytes:
    read = getattr(response, "read1", None)
    if not callable(read):
        read = getattr(response, "read", None)
        if not callable(read):
            raise OSError("PyPI response is not readable")
        if time.monotonic() >= deadline:
            raise TimeoutError("PyPI response deadline exceeded")
        payload = read(_PYPI_RESPONSE_LIMIT_BYTES + 1)
        if time.monotonic() >= deadline:
            raise TimeoutError("PyPI response deadline exceeded")
        if not isinstance(payload, bytes):
            raise OSError("PyPI response returned non-byte content")
        return payload
    payload = bytearray()
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError("PyPI response deadline exceeded")
        remaining_capacity = _PYPI_RESPONSE_LIMIT_BYTES + 1 - len(payload)
        if remaining_capacity <= 0:
            return bytes(payload)
        chunk = read(min(_PYPI_READ_CHUNK_BYTES, remaining_capacity))
        if not isinstance(chunk, bytes):
            raise OSError("PyPI response returned non-byte content")
        if not chunk:
            return bytes(payload)
        payload.extend(chunk)
        if len(payload) > _PYPI_RESPONSE_LIMIT_BYTES:
            return bytes(payload)


def _latest_compatible_release_version(
    current_version: str,
    runtime_python: str,
    *,
    include_alpha: bool = False,
) -> str | None:
    payload = _last_pypi_payload
    if not isinstance(payload, dict):
        return None
    releases = payload.get("releases")
    if not isinstance(releases, dict):
        return None
    candidates: list[tuple[Version, str]] = []
    for version_text, files in releases.items():
        if not isinstance(version_text, str) or not version_text.strip():
            continue
        try:
            parsed_version = Version(version_text)
        except InvalidVersion:
            continue
        if parsed_version.is_prerelease and (
            not include_alpha or parsed_version.pre is None or parsed_version.pre[0] != "a"
        ):
            continue
        if _is_newer_version(version_text, current_version) is not True:
            continue
        if not _release_has_non_yanked_file(files):
            continue
        requirements = _latest_version_python_requirements(version_text)
        if _python_requirements_satisfied(requirements, runtime_python):
            candidates.append((parsed_version, version_text.strip()))
    if not candidates:
        return None
    if include_alpha:
        return select_live_release(candidates, alpha_is_live=_alpha_liveness_checker())
    return max(candidates, key=lambda candidate: candidate[0])[1]


def _release_has_non_yanked_file(files: object) -> bool:
    if not isinstance(files, list):
        return False
    return any(isinstance(file_payload, dict) and not file_payload.get("yanked") for file_payload in files)


def _runtime_python_version() -> str:
    return platform.python_version()


def _latest_version_python_requirements(latest_version: str) -> tuple[str, ...] | None:
    payload = _last_pypi_payload
    if not isinstance(payload, dict):
        return None
    releases = payload.get("releases")
    if isinstance(releases, dict):
        files = releases.get(latest_version)
        if isinstance(files, list):
            requirements: list[str] = []
            for file_payload in files:
                if not isinstance(file_payload, dict) or file_payload.get("yanked"):
                    continue
                requires_python = file_payload.get("requires_python")
                if not isinstance(requires_python, str) or not requires_python.strip():
                    continue
                requirement = requires_python.strip()
                if requirement not in requirements:
                    requirements.append(requirement)
            if requirements:
                return tuple(requirements)
    info = payload.get("info")
    if isinstance(info, dict) and info.get("version") == latest_version:
        requires_python = info.get("requires_python")
        if isinstance(requires_python, str) and requires_python.strip():
            return (requires_python.strip(),)
    return None


def _python_requirements_satisfied(requirements: tuple[str, ...] | None, runtime_python: str) -> bool:
    if not requirements:
        return True
    for requires_python in requirements:
        try:
            if SpecifierSet(requires_python).contains(runtime_python, prereleases=True):
                return True
        except InvalidSpecifier:
            return True
    return False


def _format_python_requirements(requirements: tuple[str, ...] | None) -> str | None:
    if not requirements:
        return None
    return " or ".join(requirements)


def _python_runtime_blocks_update(version_check: object) -> bool:
    return isinstance(version_check, dict) and version_check.get("status") == "python_incompatible"


def _python_runtime_block_message(version_check: object) -> str:
    if not isinstance(version_check, dict):
        return "HOL Guard update requires a different Python runtime."
    latest_version = version_check.get("latest_version")
    required_python = version_check.get("required_python")
    runtime_python = version_check.get("runtime_python")
    latest_label = (
        latest_version if isinstance(latest_version, str) and latest_version.strip() else "the latest release"
    )
    requirement_label = (
        required_python
        if isinstance(required_python, str) and required_python.strip()
        else "the supported Python range"
    )
    runtime_label = runtime_python if isinstance(runtime_python, str) and runtime_python.strip() else "this Python"
    return (
        f"HOL Guard {latest_label} requires Python {requirement_label}; this install is running Python "
        f"{runtime_label}. Reinstall HOL Guard with Python {requirement_label} (for example, Python 3.13 when "
        "the latest release requires <3.14), then rerun hol-guard update."
    )


def _is_newer_version(latest_version: str, current_version: str) -> bool | None:
    try:
        latest = Version(latest_version)
        current = Version(current_version)
    except InvalidVersion:
        return None
    return latest > current


def _current_version() -> str:
    try:
        return importlib.metadata.version("hol-guard")
    except importlib.metadata.PackageNotFoundError:
        return package_version.__version__ if _is_frozen_runtime() else "unknown"


def _is_frozen_runtime() -> bool:
    return getattr(sys, "frozen", False) is True


def _is_desktop_managed_runtime() -> bool:
    return is_desktop_managed_runtime()


def _runtime_package_path() -> Path:
    return Path(__file__).resolve()


def _runtime_installer_kind() -> str | None:
    for parent in _runtime_package_path().parents:
        normalized_parent = os.fspath(parent).replace(os.sep, "/").lower()
        if "/pipx/venvs/" in normalized_parent and (parent / "pipx_metadata.json").is_file():
            return "pipx"
        if "/uv/tools/" in normalized_parent and (parent / "pyvenv.cfg").is_file():
            return "uv"
        if is_uv_tool_environment(parent):
            return "uv"
    return None


def _installer_kind() -> str:
    prefix_path = Path(sys.prefix).resolve()
    normalized_prefix = prefix_path.as_posix().lower()
    if "/uv/tools/" in normalized_prefix or is_uv_tool_environment(prefix_path):
        return "uv"
    if (prefix_path / "pipx_metadata.json").exists():
        return "pipx"
    if "/pipx/venvs/" in normalized_prefix:
        return "pipx"
    return _runtime_installer_kind() or "pip"


def _should_upgrade_from_pypi(
    *,
    current_version: str,
    version_check: dict[str, object],
    vcs_install: dict[str, object] | None,
    local_source_install: dict[str, object] | None,
) -> bool:
    if local_source_install is not None and not bool(local_source_install.get("path_exists")):
        latest_version = version_check.get("latest_version")
        if isinstance(latest_version, str) and latest_version.strip():
            newer_than_pypi = _is_newer_version(current_version, latest_version.strip())
            if newer_than_pypi is True:
                return False
        return True
    if version_check.get("update_available") is not True:
        return False
    return vcs_install is not None


def _hol_guard_package_spec(target_version: str | None = None) -> str:
    if isinstance(target_version, str) and target_version.strip() and target_version.strip() not in {"unknown"}:
        return f"hol-guard=={target_version.strip()}"
    return "hol-guard"


def _target_version_is_prerelease(target_version: str | None) -> bool:
    if not isinstance(target_version, str) or not target_version.strip():
        return False
    try:
        return Version(target_version.strip()).is_prerelease
    except InvalidVersion:
        return False


def _installer_output_text(stdout: object, stderr: object) -> str:
    return "\n".join(part.strip() for part in (str(stdout or "").strip(), str(stderr or "").strip()) if part.strip())


def _contains_any(value: str, candidates: tuple[str, ...]) -> bool:
    return any(candidate in value for candidate in candidates)


def _is_pypi_propagation_failure(installer_output: str) -> bool:
    if not _contains_any(installer_output, _PYPI_PROPAGATION_FAILURE_HINTS):
        return False
    lowered = installer_output.lower()
    return not _contains_any(lowered, _PYPI_PROPAGATION_EXCLUSION_HINTS) and not _PYPI_AUTH_STATUS_RE.search(
        installer_output
    )


def _dependency_conflict_message(installer_output: str) -> str | None:
    lowered = installer_output.lower()
    if "resolutionimpossible" not in lowered and "conflicting dependencies" not in lowered:
        return None
    if "rich" in lowered and "cisco-ai-skill-scanner" in lowered:
        return (
            "PyPI cannot install the latest HOL Guard release because hol-guard and "
            "cisco-ai-skill-scanner require incompatible rich versions. Wait for a fixed "
            "HOL Guard release, then run hol-guard update again."
        )
    return (
        "PyPI cannot install the latest HOL Guard release because of conflicting package "
        "dependencies. Check installer output for details."
    )


def _same_version(left: str, right: str) -> bool:
    try:
        return Version(left) == Version(right)
    except InvalidVersion:
        return left == right


def _wheel_install_flags(  # NOSONAR(S8495) installer flags vary by case
    wheel_version: str | None, current_version: str, *, native_repair: bool
) -> tuple[str, ...]:
    if wheel_version is None or not _same_version(wheel_version, current_version):
        # A version change only touches the dependencies it needs.
        return ()
    if native_repair:
        # The native wheel carries the same dependencies as the installed pure wheel, and Windows locks the
        # extension modules the running Guard has loaded, so pip cannot replace them.
        return ("--force-reinstall", "--no-deps")
    # A local wheel at the installed version may still declare dependencies the install lacks.
    return ("--force-reinstall",)


def _update_command(
    installer: str,
    *,
    use_pypi: bool = False,
    target_version: str | None = None,
    wheel_path: Path | None = None,
    wheel_flags: tuple[str, ...] = (),
) -> list[str]:
    if wheel_path is not None:
        wheel = str(wheel_path)
        if installer == "uv":
            return ["uv", "tool", "install", "--force", wheel]
        if installer == "pipx":
            return ["pipx", "runpip", "hol-guard", "install", *wheel_flags, wheel]
        return [sys.executable, "-m", "pip", "install", *wheel_flags, wheel]
    package = _hol_guard_package_spec(target_version)
    allow_prerelease = _target_version_is_prerelease(target_version)
    if use_pypi:
        if installer == "uv":
            command = ["uv", "tool", "install", "--force", "--refresh-package", "hol-guard"]
            if allow_prerelease:
                command.append("--prerelease=allow")
            command.append(package)
            return command
        if installer == "pipx":
            command = ["pipx", "runpip", "hol-guard", "install", "--upgrade", "--force-reinstall"]
            if allow_prerelease:
                command.append("--pre")
            command.append(package)
            return command
        command = [sys.executable, "-m", "pip", "install", "--upgrade", "--force-reinstall"]
        if allow_prerelease:
            command.append("--pre")
        command.append(package)
        return command
    if installer == "uv":
        return ["uv", "tool", "upgrade", "hol-guard"]
    if installer == "pipx":
        return ["pipx", "upgrade", "hol-guard"]
    return [sys.executable, "-m", "pip", "install", "--upgrade", "hol-guard"]


def _vcs_install_payload(direct_url: dict[str, object] | None) -> dict[str, object] | None:
    if not isinstance(direct_url, dict):
        return None
    vcs_info = direct_url.get("vcs_info")
    if not isinstance(vcs_info, dict):
        return None
    vcs = vcs_info.get("vcs")
    if not isinstance(vcs, str) or not vcs.strip():
        return None
    payload: dict[str, object] = {"kind": "vcs", "vcs": vcs.strip()}
    raw_url = direct_url.get("url")
    if isinstance(raw_url, str) and raw_url.strip():
        payload["url"] = _credential_safe_url(raw_url.strip())
    requested_revision = vcs_info.get("requested_revision")
    if isinstance(requested_revision, str) and requested_revision.strip():
        payload["requested_revision"] = requested_revision.strip()
    commit_id = vcs_info.get("commit_id")
    if isinstance(commit_id, str) and commit_id.strip():
        payload["commit_id"] = commit_id.strip()
    return payload


def _local_archive_install_payload(direct_url: dict[str, object] | None) -> dict[str, object] | None:
    if not isinstance(direct_url, dict):
        return None
    if isinstance(direct_url.get("vcs_info"), dict):
        return None
    if not isinstance(direct_url.get("archive_info"), dict):
        return None
    raw_url = direct_url.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return None
    parsed = urlparse(raw_url)
    if parsed.scheme != "file":
        return None
    raw_path = _file_url_to_path(parsed)
    if not raw_path:
        return None
    archive_path = Path(raw_path)
    if not archive_path.is_absolute():
        return {
            "kind": "local_archive",
            "archive_type": "wheel" if archive_path.suffix.lower() == ".whl" else "archive",
            "url": _credential_safe_url(raw_url),
            "path": str(archive_path),
            "path_exists": False,
            "path_resolution_error": "relative_file_url",
        }
    resolved_archive_path, path_resolution_error = _safe_resolve_path(archive_path)
    archive_path_value = resolved_archive_path or archive_path
    archive_type = "wheel" if archive_path.suffix.lower() == ".whl" else "archive"
    payload: dict[str, object] = {
        "kind": "local_archive",
        "archive_type": archive_type,
        "url": _credential_safe_url(raw_url),
        "path": str(archive_path_value),
        "path_exists": _safe_path_exists(archive_path_value),
    }
    if path_resolution_error is not None:
        payload["path_resolution_error"] = path_resolution_error
    return payload


def _recover_local_archive_install(
    local_archive_install: dict[str, object] | None,
    *,
    direct_url: dict[str, object] | None,
    guard_home: Path,
    installed_version: str,
) -> dict[str, object] | None:
    if (
        local_archive_install is None
        or local_archive_install.get("archive_type") != "wheel"
        or local_archive_install.get("path_exists") is True
    ):
        return local_archive_install
    staged_path_value = local_archive_install.get("path")
    archive_sha256 = _direct_url_archive_sha256(direct_url)
    if not isinstance(staged_path_value, str) or not archive_sha256:
        return local_archive_install
    staged_path = Path(staged_path_value)
    if not staged_path.is_absolute():
        return local_archive_install
    original_path = recover_local_wheel_original(
        guard_home=guard_home,
        staged_path=staged_path,
        installed_version=installed_version,
        wheel_sha256=archive_sha256,
    )
    if original_path is None:
        return local_archive_install
    return {
        **local_archive_install,
        "path": str(original_path),
        "path_exists": True,
        "original_source_receipt": "verified",
    }


def _optional_text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _direct_url_archive_sha256(direct_url: dict[str, object] | None) -> str | None:
    if not isinstance(direct_url, dict):
        return None
    archive_info = direct_url.get("archive_info")
    if not isinstance(archive_info, dict):
        return None
    hashes = archive_info.get("hashes")
    candidate = hashes.get("sha256") if isinstance(hashes, dict) else None
    if not isinstance(candidate, str):
        hash_value = archive_info.get("hash")
        if not isinstance(hash_value, str):
            return None
        lowered = hash_value.lower()
        for prefix in ("sha256=", "sha256:"):
            if lowered.startswith(prefix):
                candidate = hash_value[len(prefix) :]
                break
    if not isinstance(candidate, str):
        return None
    normalized = candidate.strip().lower()
    if len(normalized) != 64 or any(character not in "0123456789abcdef" for character in normalized):
        return None
    return normalized


def _local_source_install_payload(direct_url: dict[str, object] | None) -> dict[str, object] | None:
    if not isinstance(direct_url, dict):
        return None
    if isinstance(direct_url.get("vcs_info"), dict):
        return None
    if isinstance(direct_url.get("archive_info"), dict):
        return None
    raw_url = direct_url.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return None
    parsed = urlparse(raw_url)
    if parsed.scheme != "file":
        return None
    raw_path = _file_url_to_path(parsed)
    if not raw_path:
        return None
    source_path = Path(raw_path)
    if not source_path.is_absolute():
        return {
            "kind": "local_path",
            "url": _credential_safe_url(raw_url),
            "path": str(source_path),
            "path_exists": False,
            "path_resolution_error": "relative_file_url",
        }
    resolved_source_path, path_resolution_error = _safe_resolve_path(source_path)
    source_path_value = resolved_source_path or source_path
    payload: dict[str, object] = {
        "kind": "local_path",
        "url": _credential_safe_url(raw_url),
        "path": str(source_path_value),
        "path_exists": _safe_path_exists(source_path_value),
    }
    if path_resolution_error is not None:
        payload["path_resolution_error"] = path_resolution_error
    return payload


def _resolve_requested_wheel_path(wheel: str | None) -> tuple[Path | None, str | None]:
    if not isinstance(wheel, str) or not wheel.strip():
        return None, None
    candidate = Path(wheel).expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    try:
        if candidate.is_symlink():
            return None, "HOL Guard wheel path must not be a symbolic link."
    except OSError:
        return None, "Could not inspect HOL Guard wheel path."
    resolved_candidate, path_resolution_error = _safe_resolve_path(candidate)
    if path_resolution_error is not None or resolved_candidate is None:
        return None, f"Could not resolve HOL Guard wheel path {candidate}: {path_resolution_error or 'unknown error'}"
    candidate = resolved_candidate
    if not candidate.exists():
        if candidate.suffix.lower() == ".whl":
            return None, f"HOL Guard wheel not found: {candidate}"
        return None, f"Directory of wheels not found: {candidate}"
    if candidate.is_dir():

        def _safe_mtime(path: Path) -> int:
            try:
                return path.stat().st_mtime_ns
            except OSError:
                return 0

        try:
            directory_entries = list(candidate.iterdir())
        except OSError as error:
            return None, (f"Could not read HOL Guard wheel directory {candidate}: {redact_sensitive_text(str(error))}")

        wheels: list[Path] = []
        for path in directory_entries:
            if not path.is_file():
                continue
            if _parsed_hol_guard_wheel_version(path) is None:
                continue
            wheels.append(path)
        wheels.sort(
            key=lambda path: (
                _parsed_hol_guard_wheel_version(path) or Version("0"),
                _safe_mtime(path),
                path.name.lower(),
            ),
            reverse=True,
        )
        if not wheels:
            return None, f"No HOL Guard wheels found in {candidate}."
        return wheels[0], None
    if candidate.suffix.lower() != ".whl":
        return None, f"Expected a HOL Guard wheel file or a directory of wheels, got {candidate}."
    if not candidate.is_file():
        return None, f"Expected a HOL Guard wheel file, got {candidate}."
    if _parsed_hol_guard_wheel_version(candidate) is None:
        return None, f"Expected a HOL Guard wheel file, got {candidate}."
    return candidate, None


def _local_archive_update_hint(local_archive_install: dict[str, object]) -> str:
    archive_path = local_archive_install.get("path")
    if isinstance(archive_path, str) and archive_path.strip():
        return _shell_command(["hol-guard", "update", "--wheel", archive_path.strip()])
    return "hol-guard update --wheel <wheel-or-directory>"


def _file_url_to_path(parsed: ParseResult) -> str:
    path = urllib.request.url2pathname(parsed.path)
    netloc = parsed.netloc.strip()
    if netloc and netloc.lower() != "localhost":
        if os.name == "nt":
            return urllib.request.url2pathname(f"//{netloc}{path}")
        return f"//{netloc}{path}"
    return path


def _safe_resolve_path(path: Path) -> tuple[Path | None, str | None]:
    try:
        return path.resolve(strict=False), None
    except (OSError, RuntimeError) as error:
        return None, redact_sensitive_text(str(error))


def _safe_path_exists(path: Path) -> bool:
    try:
        return path.exists()
    except (OSError, RuntimeError):
        return False


def _parsed_hol_guard_wheel_version(path: Path) -> Version | None:
    filename = path.name
    suffix = path.suffix
    if suffix.lower() != ".whl":
        return None
    parts = filename[: -len(suffix)].split("-")
    if len(parts) < 5 or parts[0].lower() != "hol_guard":
        return None
    try:
        return Version(parts[1])
    except InvalidVersion:
        return None


def _direct_url_payload() -> dict[str, object] | None:
    try:
        distribution = importlib.metadata.distribution("hol-guard")
    except importlib.metadata.PackageNotFoundError:
        return None
    raw_payload = distribution.read_text("direct_url.json")
    if raw_payload is None:
        return None
    try:
        payload = json.loads(raw_payload)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _public_direct_url_payload(payload: dict[str, object]) -> dict[str, object]:
    public: dict[str, object] = {}
    for key, value in payload.items():
        if key == "url" and isinstance(value, str):
            public[key] = _credential_safe_url(value)
        elif isinstance(value, dict):
            public[key] = _public_direct_url_payload(value)
        elif isinstance(value, list):
            public[key] = [_public_direct_url_payload(item) if isinstance(item, dict) else item for item in value]
        else:
            public[key] = value
    return public


def _credential_safe_url(value: str) -> str:
    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError:
        return "[redacted-url]"
    # Older CPython releases rewrite file:relative into the absolute-looking file:///relative form.
    if parsed.scheme == "file" and not parsed.netloc and parsed.path and not parsed.path.startswith("/"):
        relative_path = parsed.path
        if parsed.params:
            relative_path = f"{relative_path};{parsed.params}"
        return f"file:{relative_path}"
    netloc = parsed.netloc
    if parsed.username is not None or parsed.password is not None:
        hostname = parsed.hostname
        if hostname is None:
            return "[redacted-url]"
        rendered_host = f"[{hostname}]" if ":" in hostname else hostname
        netloc = f"{rendered_host}:{port}" if port is not None else rendered_host
    return parsed._replace(netloc=netloc, query="", fragment="").geturl()


def _standalone_update_context(context: HarnessContext) -> TrustedUpdateContext:
    state = load_managed_policy()
    if state.status != "absent" and state.policy is None:
        raise UpdateSubprocessError("update_source_invalid")
    policy = state.policy
    network = policy.network if policy is not None else ManagedNetworkPolicy()
    index_url = policy.update.index_url if policy is not None else None
    if not network.allow_public_registries and index_url is None:
        raise UpdateSubprocessError("update_source_unconfigured")
    return build_trusted_update_context(
        guard_home=context.guard_home,
        workspace_dir=context.workspace_dir,
        installer_kind=_installer_kind(),
        source_url=index_url,
        source_kind="managed_index" if index_url is not None else "pypi",
        proxy_mode=network.proxy_mode,
        proxy_url=network.proxy_url,
        ca_bundle_path=network.ca_bundle_path,
    )


def _refresh_package_shims_after_update(
    *,
    context: HarnessContext | None,
    dry_run: bool,
    update_context: TrustedUpdateContext | None = None,
) -> tuple[dict[str, object] | None, str | None]:
    if dry_run or context is None or not _package_shim_manifest_has_installed_managers(context):
        return None, None
    refresh_context = {
        "home_dir": str(context.home_dir),
        "workspace_dir": str(context.workspace_dir) if context.workspace_dir is not None else None,
        "guard_home": str(context.guard_home),
        # This value is diagnostic input only; it is never installed as the child PATH.
        "diagnostic_path": os.environ.get("PATH", ""),
    }
    try:
        active_context = update_context or _standalone_update_context(context)
        result = active_context.run(
            active_context.python_command(_PACKAGE_SHIM_REFRESH_SCRIPT),
            input_text=json.dumps(refresh_context),
            timeout_seconds=_PACKAGE_SHIM_REFRESH_TIMEOUT_SECONDS,
        )
    except UpdateSubprocessError as error:
        return None, f"Could not refresh package firewall shims during update: {error.reason_code}"
    stdout = _normalize_output_text(result.stdout)
    stderr = _normalize_output_text(result.stderr)
    if result.output_limited:
        return None, "Could not refresh package firewall shims during update: update_installer_output_limit"
    if result.returncode != 0:
        details = subprocess_failure_summary(stderr or stdout) or f"exit code {result.returncode}"
        return None, f"Could not refresh package firewall shims during update: {details}"
    try:
        refresh_payload = json.loads(stdout) if stdout else {}
    except json.JSONDecodeError as error:
        return None, f"Could not parse package firewall refresh output during update: {error}"
    if not isinstance(refresh_payload, dict):
        return None, "Could not parse package firewall refresh output during update: invalid payload"
    after_status = refresh_payload.get("after")
    if not isinstance(after_status, dict):
        return None, "Could not parse package firewall refresh output during update: missing status"
    installed_managers = _string_list(after_status.get("installed_managers"))
    if not installed_managers:
        return None, None
    return refresh_payload, _package_shim_refresh_note(refresh_payload)


def refresh_guard_daemon_after_update(
    context: HarnessContext,
    *,
    update_context: TrustedUpdateContext | None = None,
    minimum_version: str | None = None,
) -> tuple[dict[str, object] | None, str | None]:
    """Restart a resident daemon in a fresh interpreter after a CLI package update."""

    if not (context.guard_home / "daemon-state.json").is_file():
        return None, None
    newer_runtime = _verified_newer_guard_daemon(
        context.guard_home,
        minimum_version=minimum_version,
    )
    if newer_runtime is not None:
        return (
            newer_runtime,
            "Kept the newer HOL Guard runtime active while updating the shell CLI.",
        )
    desktop_owner = retained_desktop_owner_payload(context.guard_home)
    if desktop_owner is not None:
        return desktop_owner, retained_desktop_owner_note(desktop_owner.get("daemon_version"))
    active_context: TrustedUpdateContext | None = None
    try:
        active_context = update_context or _standalone_update_context(context)
        result = active_context.run(
            active_context.python_command(_DAEMON_REFRESH_BOOTSTRAP_SCRIPT),
            input_text=json.dumps(
                {
                    "guard_home": str(context.guard_home),
                    "home_dir": str(context.home_dir),
                }
            ),
            timeout_seconds=_DAEMON_REFRESH_TIMEOUT_SECONDS,
            allow_windows_job_breakaway=True,
        )
    except UpdateSubprocessError as error:
        cleanup_verified = True
        if active_context is not None:
            cleanup_verified = _cleanup_failed_guard_daemon_refresh(active_context, context)
        return None, _daemon_refresh_failure_note(
            f"Could not restart the Guard daemon after update: {error.reason_code}",
            cleanup_verified=cleanup_verified,
        )
    stdout = _normalize_output_text(result.stdout)
    stderr = _normalize_output_text(result.stderr)
    if result.output_limited:
        cleanup_verified = _cleanup_failed_guard_daemon_refresh(active_context, context)
        return None, _daemon_refresh_failure_note(
            "Could not restart the Guard daemon after update: update_installer_output_limit",
            cleanup_verified=cleanup_verified,
        )
    if result.returncode != 0:
        cleanup_verified = _cleanup_failed_guard_daemon_refresh(active_context, context)
        details = stderr or stdout or f"exit code {result.returncode}"
        return None, _daemon_refresh_failure_note(
            f"Could not restart the Guard daemon after update: {details}",
            cleanup_verified=cleanup_verified,
        )
    try:
        payload = json.loads(stdout) if stdout else {}
    except json.JSONDecodeError as error:
        cleanup_verified = _cleanup_failed_guard_daemon_refresh(active_context, context)
        return None, _daemon_refresh_failure_note(
            f"Could not parse the Guard daemon restart result after update: {error}",
            cleanup_verified=cleanup_verified,
        )
    if not isinstance(payload, dict):
        cleanup_verified = _cleanup_failed_guard_daemon_refresh(active_context, context)
        return None, _daemon_refresh_failure_note(
            "Could not parse the Guard daemon restart result after update: invalid payload",
            cleanup_verified=cleanup_verified,
        )
    status = payload.get("status")
    if status == "not_running":
        return payload, "The Guard daemon was not running before the update; nothing to restart."
    if status == "retained_desktop_owner" and payload.get("runtime_verified") is True:
        return payload, retained_desktop_owner_note(payload.get("daemon_version"))
    if status != "restarted" or payload.get("runtime_verified") is not True:
        cleanup_verified = _cleanup_failed_guard_daemon_refresh(active_context, context)
        return payload, _daemon_refresh_failure_note(
            "Could not restart the Guard daemon after update: updated runtime was not confirmed",
            cleanup_verified=cleanup_verified,
        )
    return payload, "Restarted the Guard daemon to load the updated package."


def _cleanup_failed_guard_daemon_refresh(
    update_context: TrustedUpdateContext,
    context: HarnessContext,
) -> bool:
    """Best-effort retirement for a daemon that may have escaped a Windows Job."""

    try:
        result = update_context.run(
            update_context.python_command(_DAEMON_REFRESH_CLEANUP_SCRIPT),
            input_text=json.dumps({"guard_home": str(context.guard_home)}),
            timeout_seconds=_DAEMON_REFRESH_CLEANUP_TIMEOUT_SECONDS,
        )
    except UpdateSubprocessError:
        return False
    if result.returncode != 0 or result.output_limited or result.stderr or not result.stdout:
        return False
    lines = result.stdout.strip().splitlines()
    if len(lines) != 1:
        return False
    try:
        payload = json.loads(lines[0])
    except json.JSONDecodeError:
        return False
    if not isinstance(payload, dict) or set(payload) != {"remaining", "retired", "status"}:
        return False
    remaining = payload.get("remaining")
    retired = payload.get("retired")
    return (
        payload.get("status") == "cleaned"
        and isinstance(remaining, list)
        and not remaining
        and isinstance(retired, list)
        and all(type(pid) is int and pid > 0 for pid in retired)
    )


def _daemon_refresh_failure_note(message: str, *, cleanup_verified: bool) -> str:
    if cleanup_verified:
        return message
    return f"{message}. Guard daemon cleanup could not be verified."


def _package_shim_manifest_has_installed_managers(context: HarnessContext) -> bool:
    manifest_path = context.guard_home / "package-shims" / "manifest.json"
    try:
        raw_manifest = manifest_path.read_text(encoding="utf-8")
    except OSError:
        return False
    try:
        manifest = json.loads(raw_manifest)
    except json.JSONDecodeError:
        return False
    if not isinstance(manifest, dict):
        return False
    return bool(_string_list(manifest.get("installed_managers")))


def _package_shim_refresh_note(refresh_payload: dict[str, object]) -> str | None:
    after_status = refresh_payload.get("after")
    if not isinstance(after_status, dict):
        return None
    manager_details = after_status.get("manager_details")
    detail_items = manager_details if isinstance(manager_details, list) else []
    unhealthy_managers = [
        str(detail.get("manager"))
        for detail in detail_items
        if isinstance(detail, dict) and detail.get("integrity") in {"missing", "stale", "tampered"}
    ]
    path_repair_required = _string_list(after_status.get("path_repair_required"))
    if unhealthy_managers:
        return f"Package firewall shims still need repair after update for {', '.join(unhealthy_managers)}."
    repair_result = refresh_payload.get("repair")
    repaired = _string_list(repair_result.get("repaired")) if isinstance(repair_result, dict) else []
    if repaired:
        note = f"Refreshed package firewall shims during update for {', '.join(repaired)}."
        if path_repair_required:
            note += f" Restart your shell to reactivate {', '.join(path_repair_required)}."
        return note
    if path_repair_required:
        return (
            "Package firewall shims are current, but PATH repair is still required for "
            f"{', '.join(path_repair_required)}."
        )
    return None


def _repair_supported_harnesses(
    *,
    context: HarnessContext | None,
    store: GuardStore | None,
    workspace: str | None,
    now: str | None,
    dry_run: bool,
    update_context: TrustedUpdateContext,
) -> tuple[list[dict[str, object]], list[str]]:
    """Repair managed harnesses in the updater's already-bound interpreter."""

    if dry_run or context is None or store is None or now is None:
        return [], []
    repair_payload = {
        "home_dir": str(context.home_dir),
        "workspace_dir": str(context.workspace_dir) if context.workspace_dir is not None else workspace,
        "guard_home": str(context.guard_home),
        "home_override_explicit": context.home_override_explicit,
        "now": now,
    }
    try:
        result = update_context.run(
            update_context.python_command(_HARNESS_REPAIR_SCRIPT),
            input_text=json.dumps(repair_payload),
            timeout_seconds=_HARNESS_REPAIR_TIMEOUT_SECONDS,
        )
    except UpdateSubprocessError as error:
        return [], [f"Could not repair supported harnesses during update: {error.reason_code}"]
    if result.output_limited:
        return [], ["Could not repair supported harnesses during update: update_installer_output_limit"]
    if result.returncode != 0:
        return [], ["Could not repair supported harnesses during update: update_repair_failed"]
    try:
        repair_result = json.loads(result.stdout)
    except json.JSONDecodeError:
        return [], ["Could not repair supported harnesses during update: update_repair_output_invalid"]
    if not isinstance(repair_result, dict) or set(repair_result) != {"managed_installs", "notes"}:
        return [], ["Could not repair supported harnesses during update: update_repair_output_invalid"]
    raw_installs = repair_result.get("managed_installs")
    raw_notes = repair_result.get("notes")
    if not isinstance(raw_installs, list) or not isinstance(raw_notes, list):
        return [], ["Could not repair supported harnesses during update: update_repair_output_invalid"]
    if not all(isinstance(item, dict) for item in raw_installs) or not all(isinstance(item, str) for item in raw_notes):
        return [], ["Could not repair supported harnesses during update: update_repair_output_invalid"]
    return [dict(item) for item in raw_installs], [str(item) for item in raw_notes]


def _repair_supported_harnesses_in_process(
    *,
    context: HarnessContext,
    store: GuardStore,
    workspace: str | None,
    now: str,
    dry_run: bool,
) -> tuple[list[dict[str, object]], list[str]]:
    """Perform repair after the trusted subprocess boundary has been crossed."""

    if dry_run:
        return [], []
    repaired_codex, codex_warning = _repair_codex_install(
        context=context,
        store=store,
        workspace=workspace,
        now=now,
    )
    repaired_installs = [repaired_codex] if repaired_codex is not None else []
    repair_notes = [codex_warning] if codex_warning is not None else []
    repaired_cursor, cursor_warning = _repair_cursor_install(
        context=context,
        store=store,
        workspace=workspace,
        now=now,
    )
    if repaired_cursor is not None:
        repaired_installs.append(repaired_cursor)
    if cursor_warning is not None:
        repair_notes.append(cursor_warning)
    for repair_kind in ("grok", "bounded"):
        repaired, warnings = native_update_repair(
            repair_kind, context=context, store=store, workspace=workspace, now=now
        )
        repaired_installs.extend(repaired)
        repair_notes.extend(warnings)
    legacy_omp_migration, legacy_omp_warning = _migrate_legacy_omp_install(
        context=context,
        store=store,
        workspace=workspace,
        now=now,
    )
    if legacy_omp_migration is not None:
        repaired_installs.append(legacy_omp_migration)
    if legacy_omp_warning is not None:
        repair_notes.append(legacy_omp_warning)
    for harness, display_name in (("pi", "Pi"), ("omp", "Oh My Pi")):
        if harness == "omp" and legacy_omp_migration is not None:
            continue
        repaired_pi_family, pi_family_warning = _repair_pi_family_install(
            harness=harness,
            display_name=display_name,
            context=context,
            store=store,
            workspace=workspace,
            now=now,
        )
        if repaired_pi_family is not None:
            repaired_installs.append(repaired_pi_family)
        if pi_family_warning is not None:
            repair_notes.append(pi_family_warning)
    opencode_note = _refresh_opencode_pretool_plugin(context=context, store=store)
    if opencode_note is not None:
        repair_notes.append(opencode_note)
    return repaired_installs, repair_notes


def _migrate_legacy_omp_install(
    *,
    context: HarnessContext,
    store: GuardStore,
    workspace: str | None,
    now: str,
) -> tuple[dict[str, object] | None, str | None]:
    """Split only a verified extension from the former combined Pi installation."""

    try:
        pi_install = store.get_managed_install("pi")
        omp_install = store.get_managed_install("omp")
    except (json.JSONDecodeError, sqlite3.Error):
        return None, None
    if omp_install is not None or pi_install is None:
        return None, None
    try:
        verified = legacy_omp_extension_is_verified(context, pi_install)
    except (OSError, RuntimeError, ValueError) as error:
        return None, f"Could not verify legacy Oh My Pi protection during update: {error}"
    if not verified:
        return None, None
    try:
        repair_context, repair_workspace = _repair_context_from_managed_install(context, pi_install)
        payload = apply_managed_install(
            "install",
            "omp",
            False,
            repair_context,
            store,
            repair_workspace or workspace,
            now,
        )
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, sqlite3.Error) as error:
        return None, f"Could not migrate verified Oh My Pi protection during update: {error}"
    migrated = payload.get("managed_install")
    if not isinstance(migrated, dict):
        return None, "Could not migrate verified Oh My Pi protection during update: managed install was not recorded"
    return migrated, None


def _repair_pi_family_install(
    *,
    harness: str,
    display_name: str,
    context: HarnessContext,
    store: GuardStore,
    workspace: str | None,
    now: str,
) -> tuple[dict[str, object] | None, str | None]:
    """Rewrite one managed Pi-family extension after package updates."""

    try:
        managed_install = store.get_managed_install(harness)
    except (json.JSONDecodeError, sqlite3.Error):
        return None, None
    if managed_install is None or not bool(managed_install.get("active")):
        return None, None
    try:
        repair_context, repair_workspace = _repair_context_from_managed_install(context, managed_install)
        if _pi_family_extension_is_current(harness=harness, context=repair_context):
            return None, None
        payload = apply_managed_install(
            "install",
            harness,
            False,
            repair_context,
            store,
            repair_workspace or workspace,
            now,
        )
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, sqlite3.Error) as error:
        return None, f"Could not refresh {display_name} protection during update: {error}"
    repaired = payload.get("managed_install")
    if not isinstance(repaired, dict):
        return None, f"Could not refresh {display_name} protection during update: managed install was not recorded"
    return repaired, None


def _pi_family_extension_is_current(*, harness: str, context: HarnessContext) -> bool:
    """Return whether the managed Pi/OMP extension already matches this package."""

    if harness not in {"pi", "omp"}:
        return False
    return extension_is_current(harness, context)


def _repair_cursor_install(
    *,
    context: HarnessContext,
    store: GuardStore,
    workspace: str | None,
    now: str,
) -> tuple[dict[str, object] | None, str | None]:
    try:
        managed_install = store.get_managed_install("cursor")
    except (json.JSONDecodeError, sqlite3.Error):
        return None, None
    if managed_install is None or not bool(managed_install.get("active")):
        return None, None
    manifest = managed_install.get("manifest")
    if not isinstance(manifest, dict):
        return None, "Could not inspect Cursor protection during update: managed manifest is invalid"
    surface_value = manifest.get("surface")
    surface: str | None = (
        surface_value if isinstance(surface_value, str) and surface_value in {"editor", "all"} else None
    )
    if surface is None:
        return None, None
    try:
        repair_context, repair_workspace = _repair_context_from_managed_install(context, managed_install)
        hook_state = cursor_native_hook_state(repair_context)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, sqlite3.Error) as error:
        return None, f"Could not inspect Cursor protection during update: {error}"
    if hook_state["protection_active"] is True:
        return None, None
    try:
        repair_surface = None if surface == "all" else surface
        payload = apply_managed_install(
            "install",
            "cursor",
            False,
            repair_context,
            store,
            repair_workspace or workspace,
            now,
            surface=repair_surface,
        )
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, sqlite3.Error) as error:
        return None, f"Could not repair Cursor protection during update: {error}"
    repaired = payload.get("managed_install")
    if not isinstance(repaired, dict):
        return None, "Could not repair Cursor protection during update: managed install was not recorded"
    return repaired, None


def _repair_codex_install(
    *,
    context: HarnessContext,
    store: GuardStore,
    workspace: str | None,
    now: str,
) -> tuple[dict[str, object] | None, str | None]:
    try:
        repair_target = _codex_repair_target(context, store)
    except ValueError as error:
        return None, f"Could not inspect Codex protection during update: {error}"
    if repair_target is None:
        return None, None
    repair_context, repair_workspace = repair_target
    try:
        hook_state = codex_native_hook_state(repair_context)
    except (OSError, RuntimeError) as error:
        return None, f"Could not inspect Codex protection during update: {error}"
    if (
        bool(hook_state["protection_active"])
        and hook_state.get("integrity_status") == "valid"
        and bool(hook_state["shell_protection_active"])
    ):
        return None, None
    try:
        payload = apply_managed_install(
            "install",
            "codex",
            False,
            repair_context,
            store,
            repair_workspace,
            now,
        )
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, sqlite3.Error) as error:
        return None, f"Could not repair Codex protection during update: {error}"
    try:
        repaired_state = codex_native_hook_state(repair_context)
    except (OSError, RuntimeError) as error:
        return None, f"Could not verify repaired Codex protection during update: {error}"
    if not bool(repaired_state.get("protection_active")) or repaired_state.get("integrity_status") != "valid":
        reason = str(repaired_state.get("integrity_reason") or "codex_hook_integrity_readback_failed")
        return None, f"Could not verify repaired Codex protection during update: {reason}"
    managed_install = payload.get("managed_install")
    return (managed_install if isinstance(managed_install, dict) else None), None


def _codex_repair_target(context: HarnessContext, store: GuardStore) -> tuple[HarnessContext, str | None] | None:
    try:
        managed_install = store.get_managed_install("codex")
    except (json.JSONDecodeError, sqlite3.Error):
        return _codex_backup_repair_target(context)
    if managed_install is not None and bool(managed_install.get("active")):
        return _repair_context_from_managed_install(context, managed_install)
    return _codex_backup_repair_target(context)


def _codex_backup_repair_target(context: HarnessContext) -> tuple[HarnessContext, str | None] | None:
    for repair_context in _codex_backup_repair_contexts(context):
        if not codex_paths(repair_context).backup.is_file():
            continue
        repair_workspace = str(repair_context.workspace_dir) if repair_context.workspace_dir is not None else None
        return repair_context, repair_workspace
    return None


def _codex_backup_repair_contexts(context: HarnessContext) -> tuple[HarnessContext, ...]:
    return (context,)


def build_guard_update_status_payload(*, guard_home: Path | None = None) -> dict[str, object]:
    resolved_guard_home = guard_home or resolve_guard_home()
    guard_config = load_guard_config(resolved_guard_home)
    update_channel = guard_config.update_channel
    update_mode = getattr(guard_config, "update_mode", "automatic")
    include_alpha = update_channel == "alpha"
    install_surface = build_guard_install_surface_payload()
    installer = str(install_surface.get("installer") or "")
    binary_diagnostics = install_surface.get("binary_diagnostics")
    if not isinstance(binary_diagnostics, dict):
        binary_diagnostics = {}
    managed_state = load_managed_policy()
    managed_policy = managed_state.policy
    source_kind = (
        "managed_index" if managed_policy is not None and managed_policy.update.index_url is not None else "pypi"
    )
    auto_updatable = True
    blocked_reason: str | None = None
    trusted_failure_reason: str | None = None
    recovery_reinstall_available = False
    installed_distribution = (
        InstalledDistribution(
            name="hol-guard",
            version=_current_version(),
            root=Path(sys.executable).resolve().parent,
        )
        if installer == "desktop"
        else None
    )

    if managed_state.status != "absent" and managed_policy is None:
        auto_updatable = False
        blocked_reason = "The managed update policy is unavailable or invalid."
    elif managed_policy is not None and managed_policy.update.owner == "mdm":
        auto_updatable = False
        blocked_reason = "HOL Guard updates are managed by the organization."
    elif (
        managed_policy is not None
        and not managed_policy.network.allow_public_registries
        and managed_policy.update.index_url is None
    ):
        auto_updatable = False
        blocked_reason = "An organization-configured package source is required."
    elif installer == "desktop":
        desktop_version = installed_distribution.version if installed_distribution is not None else _current_version()
        include_alpha, auto_updatable, blocked_reason = desktop_update_status_state(
            current_version=desktop_version,
            requested_alpha=include_alpha,
        )
    else:
        try:
            installed_distribution = _status_installed_distribution(
                installer=installer,
                managed_policy=managed_policy,
                guard_home=resolved_guard_home,
            )
        except UpdateSubprocessError as error:
            auto_updatable = False
            trusted_failure_reason = error.reason_code
            blocked_reason = "The trusted update environment could not be verified."

    # Verification failures block updates, but they must not erase display
    # metadata for the package that is already running.
    current_version = installed_distribution.version if installed_distribution is not None else _current_version()
    direct_url = installed_distribution.direct_url if installed_distribution is not None else None
    local_source_install = _local_source_install_payload(direct_url)
    local_archive_install = _recover_local_archive_install(
        _local_archive_install_payload(direct_url),
        direct_url=direct_url,
        guard_home=resolved_guard_home,
        installed_version=current_version,
    )
    version_check = (
        _version_check_payload(
            current_version,
            source_kind=source_kind,
            network_policy=(managed_policy.network if managed_policy is not None else ManagedNetworkPolicy()),
            include_alpha=include_alpha,
        )
        if installed_distribution is not None
        else {
            "source": source_kind,
            "status": "unavailable",
            "current_version": current_version if current_version != "unknown" else None,
            "latest_version": None,
            "update_available": None,
        }
    )

    if candidate_plan_unavailable(version_check):
        auto_updatable = False
        blocked_reason = PLAN_UNAVAILABLE_MESSAGE
        trusted_failure_reason = PLAN_UNAVAILABLE_REASON
    elif installer != "desktop" and auto_updatable and _python_runtime_blocks_update(version_check):
        auto_updatable = False
        blocked_reason = _python_runtime_block_message(version_check)
    elif auto_updatable and isinstance(direct_url, dict):
        if bool(_read_direct_url_dir_info(direct_url).get("editable")):
            auto_updatable = False
            blocked_reason = (
                "This install was set up from local source code. Re-run your usual local install command instead."
            )
        elif (
            local_archive_install is not None
            and str(local_archive_install.get("archive_type") or "") == "wheel"
            and not native_wheel_install_recorded(
                resolved_guard_home,
                archive_sha256=_direct_url_archive_sha256(direct_url),
                archive_path=_optional_text(local_archive_install.get("path")),
                installed_version=current_version,
            )
        ):
            auto_updatable = False
            if bool(local_archive_install.get("path_exists")):
                blocked_reason = (
                    "This install was set up from a local wheel. "
                    "Re-run `hol-guard update --wheel <wheel-or-directory>` "
                    "or your usual local install command instead."
                )
            else:
                blocked_reason = (
                    "This install was set up from a local wheel whose source file is no longer available. "
                    "Pass a new wheel with `hol-guard update --wheel <wheel-or-directory>` "
                    "or re-run your usual local install command instead."
                )
            recovery_reinstall_available = True
        elif local_source_install is not None and bool(local_source_install.get("path_exists")):
            auto_updatable = False
            blocked_reason = (
                "This install was set up from a local folder. Re-run your usual local install command instead."
            )
            # Recovery can convert this install back to a normal PyPI package.
            recovery_reinstall_available = True

    update_available = auto_updatable and version_check.get("update_available") is True
    latest_version = version_check.get("latest_version")
    recovery_reinstall_command = (
        _shell_command(["hol-guard", "update", "--force-pypi-reinstall"]) if recovery_reinstall_available else None
    )
    payload: dict[str, object] = {
        "current_version": current_version,
        "latest_version": latest_version if isinstance(latest_version, str) else None,
        "installer": installer,
        "binary_diagnostics": binary_diagnostics,
        "version_check": version_check,
        "auto_updatable": auto_updatable,
        "update_available": update_available,
        "blocked_reason": blocked_reason,
        "python_update_required": False if installer == "desktop" else _python_runtime_blocks_update(version_check),
        "recovery_reinstall_available": recovery_reinstall_available,
        "recovery_reinstall_command": recovery_reinstall_command,
        "release_channel": "alpha" if include_alpha else update_channel,
        "update_mode": update_mode,
    }
    if trusted_failure_reason is not None:
        payload["reason_code"] = trusted_failure_reason
    return finalize_desktop_update_status(
        payload,
        pypi_payload=_last_pypi_payload,
        network_policy=managed_policy.network if managed_policy is not None else ManagedNetworkPolicy(),
    )


def _status_installed_distribution(
    *,
    installer: str,
    managed_policy: ManagedPolicy | None,
    guard_home: Path,
) -> InstalledDistribution:
    network = managed_policy.network if managed_policy is not None else ManagedNetworkPolicy()
    index_url = managed_policy.update.index_url if managed_policy is not None else None
    context = build_trusted_update_context(
        guard_home=guard_home,
        workspace_dir=None,
        installer_kind=installer,
        source_url=index_url,
        source_kind="managed_index" if index_url is not None else "pypi",
        proxy_mode=network.proxy_mode,
        proxy_url=network.proxy_url,
        ca_bundle_path=network.ca_bundle_path,
    )
    return context.query_distribution()


__all__ = [
    "build_guard_install_surface_payload",
    "build_guard_update_status_payload",
    "bundled_native_runtime_report",
    "repair_native_runtime_if_missing",
    "run_guard_update",
]
