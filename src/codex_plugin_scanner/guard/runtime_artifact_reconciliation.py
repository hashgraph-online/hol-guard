"""Reconcile Guard-managed runtime artifacts when daemon ownership changes."""

from __future__ import annotations

import json
import sqlite3
import sys
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import resolve_guard_home_for_user_home
from .cursor_hook_ops import rebind_stale_cursor_hooks
from .harness_context import HarnessContext
from .shim_refresh import refresh_stale_harness_shims
from .shims import package_shim_dashboard_status, package_shim_status, repair_package_shims
from .store import GuardStore

_LAUNCH_SCAN_LAUNCHERS_FEATURE = "native-hook-launch-scan-launchers-v1"
_REPORT_FEATURE = "native-guard-repair-report-v1"
_REPORT_TIMEOUT_SECONDS = 10.0
_REPORT_OUTPUT_LIMIT = 64 * 1024


@dataclass(frozen=True, slots=True)
class RuntimeArtifactReconciliation:
    """Result of one bounded reconciliation pass."""

    refreshed_launchers: tuple[str, ...]
    repaired_harnesses: tuple[str, ...]
    repaired_package_managers: tuple[str, ...]
    failed_harnesses: tuple[str, ...]
    errors: tuple[str, ...]

    @property
    def changed(self) -> bool:
        return bool(self.refreshed_launchers or self.repaired_harnesses or self.repaired_package_managers)

    @property
    def healthy(self) -> bool:
        return not self.failed_harnesses and not self.errors


def _runtime_context(
    store: GuardStore,
    *,
    home_dir: Path | None = None,
) -> HarnessContext:
    current_home = Path.home().resolve()
    resolved_home = home_dir.resolve() if home_dir is not None else current_home
    guard_home = store.guard_home.resolve()
    return HarnessContext(
        home_dir=resolved_home,
        workspace_dir=None,
        guard_home=guard_home,
        # The user's own home with its default Guard home is not an override.
        # Marking it explicit pins `--home` into the hooks, which `doctor` and
        # `repair` (run without `--home`) read as a changed fallback and rewrite,
        # and the next daemon start pins it again. A custom Guard home stays
        # explicit so the hooks keep reaching the state this daemon serves.
        home_override_explicit=not _is_default_home(resolved_home, guard_home, current_home=current_home),
    )


def _is_default_home(home_dir: Path, guard_home: Path, *, current_home: Path) -> bool:
    """Whether ``home_dir`` and ``guard_home`` are what a plain `hol-guard` command resolves."""

    if home_dir != current_home:
        return False
    try:
        return resolve_guard_home_for_user_home(current_home).resolve() == guard_home
    except (OSError, RuntimeError, ValueError):
        return False


def _package_shim_reconciliation_status(context: HarnessContext) -> dict[str, object]:
    """Use persisted shell activation for daemon health, not the daemon PATH.

    The resident daemon intentionally does not source interactive shell profiles.
    When the Guard shims are intact and their profile blocks are present, a
    restart-required process PATH is expected and must not degrade protection.
    Keep the raw status as the fallback for incomplete or damaged setup.
    """

    status = package_shim_status(context)
    if status.get("path_status") == "restart_required" and status.get("shell_profile_configured") is True:
        return package_shim_dashboard_status(context)
    return status


def _current_durable_runtime_digest() -> str | None:
    """The digest a frozen build's hook commands should pin, or None.

    Only a frozen build writes ``native-runtime/<sha256>`` into hook commands,
    so a source install never repins them.
    """

    if not getattr(sys, "frozen", False):
        return None
    from .native_runtime import native_runtime_status

    status = native_runtime_status()
    if not status.available or not status.compatible or status.identity is None:
        return None
    return status.identity.sha256


def current_guard_python() -> str | None:
    """The interpreter this process bakes into hook artifacts, or None when frozen.

    A frozen Guard has no Python install of its own, so every launcher that
    runs the Guard package through an interpreter belongs to another install.
    """

    if bool(getattr(sys, "frozen", False)):
        return None
    return str(Path(sys.executable).absolute())


def _scan_interpreter(guard_home: Path) -> dict[str, object]:
    """The scan's view of which launchers this Guard owns.

    A frozen Core writes a launcher as each bounded bridge's
    ``python_executable``; the runtime needs it to tell the Core's own bridges
    from another install's. The bridge config takes the caller's
    ``cli_executable`` (the Desktop ``current-hol-guard`` shim when it can run,
    which on Windows is a ``.cmd``), while other hooks take
    ``guard_cli_launcher()``. Both are sent so either one is recognized. An
    older runtime rejects the field, so it is sent only when the runtime
    offers it.
    """

    interpreter: dict[str, object] = {"current": current_guard_python(), "guard_home": str(guard_home)}
    if bool(getattr(sys, "frozen", False)):
        from .mdm.runtime_request import runtime_offers
        from .stable_guard_cli import guard_cli_launcher, prune_safe_cli_executable

        if runtime_offers(_LAUNCH_SCAN_LAUNCHERS_FEATURE):
            executable = str(Path(sys.executable).expanduser().absolute())
            interpreter["launchers"] = list(
                dict.fromkeys((prune_safe_cli_executable(executable), guard_cli_launcher()))
            )
    return interpreter


def repair_failing_managed_harness_hooks(
    store: GuardStore,
    *,
    home_dir: Path | None = None,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Send this process's rendering facts for native hook reconciliation."""
    from .cli.native_managed_install import managed_install_timeout
    from .codex_harness_client import live_hook_fields
    from .native_harness_client import ask, canonical_harness, wire_context
    from .native_install_facts import install_facts
    from .native_owned import owner_request

    context = _runtime_context(store, home_dir=home_dir)
    installs = [install for install in store.list_managed_installs() if install.get("active") is True]
    if not installs:
        return (), ()
    verification = HarnessContext(home_dir=Path.home().resolve(), workspace_dir=None, guard_home=context.guard_home)
    verification_context = wire_context(verification)
    interpreter = _scan_interpreter(context.guard_home)
    runtime_digest = _current_durable_runtime_digest()
    repaired: list[str] = []
    failed: list[str] = []
    for install in installs:
        harness = install.get("harness")
        if not isinstance(harness, str):
            continue
        stored = install.get("workspace")
        workspace = stored if isinstance(stored, str) and stored else None
        name = harness
        facts = None
        with suppress(OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
            scoped = replace(
                context,
                workspace_dir=Path(workspace).expanduser().resolve() if workspace is not None else None,
                workspace_override_explicit=workspace is not None,
            )
            name = canonical_harness(harness)
            facts = install_facts(scoped, (name,))
        fields: dict[str, Any] = owner_request(context.guard_home, actor="managed.install")
        if name == "codex":
            with suppress(ImportError, OSError, RuntimeError, TypeError, ValueError):
                fields["codex"], _ = live_hook_fields(verification)
        if name in {"pi", "omp"}:
            from .extension_runtime import extension_runtime

            with suppress(OSError, RuntimeError, TypeError, ValueError, KeyError):
                fields["runtime"] = extension_runtime()
        try:
            answer = ask(
                "reconcile_managed_hooks",
                context,
                timeout_seconds=managed_install_timeout((name,)),
                **fields,
                verification_context=verification_context,
                candidate={"harness": harness, "workspace": workspace, "facts": facts},
                now=datetime.now(timezone.utc).isoformat(),
                source=store.guard_source,
                interpreter=interpreter,
                runtime_digest=runtime_digest,
            )
            if not isinstance(answer.get("repaired"), list) or not isinstance(answer.get("failed"), list):
                raise ValueError("Native harness repair returned an invalid result")
        except (OSError, RuntimeError, TypeError, ValueError):
            failed.append(harness)
            continue
        repaired.extend(_names(answer["repaired"]))
        failed.extend(_names(answer["failed"]))
    return tuple(repaired), tuple(failed)


def reconcile_runtime_artifacts(
    store: GuardStore,
    *,
    home_dir: Path | None = None,
) -> RuntimeArtifactReconciliation:
    """Bring existing Guard-owned artifacts in line with the active runtime.

    The pass never enrolls a new harness or package manager. It only refreshes
    artifacts already represented by a managed install or package-shim
    manifest, so daemon restarts cannot broaden protection scope.
    """

    context = _runtime_context(store, home_dir=home_dir)
    installs: list[Mapping[str, object]] = list(store.list_managed_installs())

    launcher_result = refresh_stale_harness_shims(
        home_dir=context.home_dir,
        guard_home=context.guard_home,
        managed_installs=installs,
    )
    repaired_harnesses, failed_harnesses = repair_failing_managed_harness_hooks(
        store,
        home_dir=context.home_dir,
    )
    try:
        cursor_rebind = rebind_stale_cursor_hooks(store.guard_home, home_dir=context.home_dir)
    except (OSError, RuntimeError, UnicodeError) as error:
        cursor_rebind = {
            "rebound": False,
            "reason": "cursor_hook_script_rebind_failed",
            "error": str(error),
        }
    package = _package_shim_pass(context)
    from .mdm.runtime_request import runtime_answer

    answer = runtime_answer(
        _REPORT_FEATURE,
        "guard-repair-report",
        {
            "schema": "guard-repair-report.v1",
            "op": "reconcile",
            "launcher_errors": [str(error) for error in launcher_result.errors],
            "repaired_harnesses": list(repaired_harnesses),
            "failed_harnesses": list(failed_harnesses),
            "cursor_rebind": {
                key: cursor_rebind.get(key)
                for key in ("rebound", "reason", "error")
                if isinstance(cursor_rebind.get(key), (str, bool))
            },
            "package": package,
        },
        output_limit=_REPORT_OUTPUT_LIMIT,
        timeout_seconds=_REPORT_TIMEOUT_SECONDS,
    )
    if answer is None:
        return RuntimeArtifactReconciliation(
            refreshed_launchers=launcher_result.refreshed,
            repaired_harnesses=repaired_harnesses,
            repaired_package_managers=_names(package.get("repaired")),
            failed_harnesses=failed_harnesses,
            errors=(*(f"launcher:{error}" for error in launcher_result.errors), "runtime:reconcile_unanswered"),
        )
    return RuntimeArtifactReconciliation(
        refreshed_launchers=launcher_result.refreshed,
        repaired_harnesses=_names(answer.get("repaired_harnesses")),
        repaired_package_managers=_names(answer.get("repaired_package_managers")),
        failed_harnesses=_names(answer.get("failed_harnesses")),
        errors=_names(answer.get("errors")),
    )


def _names(value: object) -> tuple[str, ...]:
    return tuple(item for item in value if isinstance(item, str)) if isinstance(value, list) else ()


def _package_shim_pass(context: HarnessContext) -> dict[str, object]:
    """Repair the installed package shims and return what each step saw.

    The runtime turns these into the pass's errors; a step that raised still
    reports the manifest state it read first.
    """

    package: dict[str, object] = {}
    try:
        shim_status = _package_shim_reconciliation_status(context)
        installed_values = shim_status.get("installed_managers")
        installed_managers = (
            [manager for manager in installed_values if isinstance(manager, str)]
            if isinstance(installed_values, list)
            else []
        )
        manifest_state = shim_status.get("manifest_state")
        package["initial"] = {
            "manifest_state": manifest_state if isinstance(manifest_state, (str, bool)) else None,
            "installed_managers": installed_managers,
        }
        if installed_managers:
            package_result = repair_package_shims(context, managers=tuple(installed_managers))
            repaired_values = package_result.get("repaired")
            package["repaired"] = (
                [manager for manager in repaired_values if isinstance(manager, str)]
                if isinstance(repaired_values, list)
                else []
            )
            details = _package_shim_reconciliation_status(context).get("manager_details")
            package["verified"] = {
                "manager_details": [
                    {
                        "manager": detail.get("manager"),
                        "integrity": detail.get("integrity"),
                        "path_active": detail.get("path_active"),
                    }
                    for detail in details
                    if isinstance(detail, dict)
                ]
                if isinstance(details, list)
                else None
            }
    except (OSError, RuntimeError, TypeError, ValueError, json.JSONDecodeError):
        package["failed"] = True
    return package
