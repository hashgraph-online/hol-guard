"""Guard CLI command dispatch helpers."""

# ruff: noqa: F403, F405

from __future__ import annotations

from contextlib import suppress
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from ._commands_shared import _now, _require_guard_config, _require_guard_context, _require_guard_store
    from .commands_support_connect import (
        _announce_guard_device_connect_copy,
        _build_guard_device_connect_payload,
        _finalize_guard_connect_payload,
        _guard_ci_safe_connect_options,
        _manual_guard_login_payload,
    )
    from .commands_support_interaction import _emit
    from .commands_support_service import (
        _guard_service_login_payload,
        _guard_service_status_payload,
        _guard_service_sync_failure_message,
        _guard_service_sync_payload,
        _guard_sync_failure_message,
        _validated_supply_chain_sync_payload,
    )


from ..cloud_sync_busy import GUARD_SYNC_IN_PROGRESS_MESSAGE, GuardCloudSyncBusyError
from ..local_supply_chain import _resolve_guard_sync_auth_context as _local_resolve_guard_sync_auth_context
from ..mdm.user_health import (
    configure_user_health_leases,
    run_user_health_cadence,
    user_health_report_due,
    user_health_status,
)
from ..runtime.command_capability import (
    CommandCapabilityError,
    approve_pending_command,
    issue_command_capability,
    revoke_command_capability,
)
from ..runtime.command_executors import SUPPORTED_COMMAND_OPERATIONS
from ..runtime.command_queue import command_queue_status
from ..supply_chain_repair import repair_sync_intelligence
from ..supply_chain_workspace_audit import (
    build_supply_chain_explain_payload,
    build_workspace_audit_payload,
    build_workspace_scan_payload,
)
from ._commands_shared import *
from .commands_dispatch_cloud_review import apply_connect_time_cloud_review_consent
from .commands_parser_helpers import *
from .commands_support_service import _dispatch_guard_daemon_command


def _sync_has_failed_audits(payload: dict[str, object]) -> bool:
    audits = payload.get("workspace_audits")
    return isinstance(audits, dict) and int(audits.get("failed_jobs", 0) or 0) > 0


def _cloud_guard_sync_auth_context(store: GuardStore) -> dict[str, object]:
    resolver = globals().get("_resolve_guard_sync_auth_context")
    if callable(resolver):
        return cast(dict[str, object], resolver(store))
    return _local_resolve_guard_sync_auth_context(store)


def _run_guard_login_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    store = _require_guard_store(store)
    manual_login = _manual_guard_login_payload(args=args, store=store)
    if manual_login is not None:
        payload, exit_code = manual_login
        if payload is not None:
            _emit("login", payload, getattr(args, "json", False))
        return exit_code
    payload, exit_code = _build_guard_device_connect_payload(
        store=store,
        connect_url=args.connect_url,
        use_browser_oauth=True,
        open_device_browser=False,
        wait_timeout_seconds=int(getattr(args, "wait_timeout_seconds", 180) or 180),
        announce_copy=None if getattr(args, "json", False) else _announce_guard_device_connect_copy,
        home_dir=context.home_dir if context is not None else None,
        workspace_dir=context.workspace_dir if context is not None else workspace,
    )
    if payload is None:
        return exit_code
    _emit("connect", payload, getattr(args, "json", False))
    return exit_code


def _run_guard_remote_pair_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    store = _require_guard_store(store)
    context = _require_guard_context(context)
    return dispatch_guard_remote_pair_command(
        args=args,
        store=store,
        context=context,
        emit=_emit,
        finalize_connect_payload=_finalize_guard_connect_payload,
        now=_now(),
    )


def _run_guard_connect_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    store = _require_guard_store(store)
    connect_subcommand = getattr(args, "connect_command", None)
    hosted = getattr(args, "hosted_network", False)
    if hosted and not getattr(args, "inbox_setup", False):
        print("--hosted-network requires --inbox-setup.", file=sys.stderr)
        return 2
    if getattr(args, "inbox_setup", False):
        from .inbox_setup import run_inbox_setup

        if connect_subcommand or not args.headless or args.ci_safe or store.guard_source != "default":
            print("Use the headless connection from your Cluster invitation.", file=sys.stderr)
            return 2
        return run_inbox_setup(store.guard_home, hosted=hosted)
    if connect_subcommand == "repair":
        payload = run_guard_connect_repair_command(
            store=store,
            sync_url=args.sync_url,
            connect_url=args.connect_url,
        )
        _emit("connect", payload, getattr(args, "json", False))
        return 0
    if connect_subcommand == "sources":
        sources = store.list_oauth_sources()
        _emit("connect", {"sources": sources}, getattr(args, "json", False))
        return 0
    if connect_subcommand == "reassign-quarantined":
        approved_source = getattr(args, "confirm_source", None)
        approved_workspace = getattr(args, "confirm_workspace", None)
        if not isinstance(approved_source, str) or not isinstance(approved_workspace, str):
            print(
                "reassign-quarantined requires --confirm-source and --confirm-workspace",
                file=sys.stderr,
            )
            return 2
        try:
            reassigned = store.reassign_quarantined_review_events(
                approved_source=approved_source,
                approved_workspace_id=approved_workspace,
            )
        except ValueError as error:
            print(str(error), file=sys.stderr)
            return 2
        _emit(
            "connect",
            {
                "status": "reassigned",
                "source": store.guard_source,
                "workspace_id": approved_workspace,
                "reassigned_count": reassigned,
            },
            getattr(args, "json", False),
        )
        return 0
    if connect_subcommand in {"status", "re-pair"}:
        payload = build_connect_status_payload(
            store=store,
            sync_url=args.sync_url,
            connect_url=args.connect_url,
            action=str(connect_subcommand),
        )
        _emit("connect", payload, getattr(args, "json", False))
        return 0
    try:
        ci_safe, machine_label = _guard_ci_safe_connect_options(args)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    headless = bool(getattr(args, "headless", False))
    profile = getattr(args, "cluster_inbox", None)
    if profile is not None:
        import http.client

        from ..browser_opener import open_browser_url
        from .connect_flow import run_guard_device_connect_command

        if not headless or ci_safe or getattr(args, "cloud_workspace", None):
            print("Use the headless connection from your Cluster invitation.", file=sys.stderr)
            return 2
        try:
            run_guard_device_connect_command(
                store=store,
                connect_url=args.connect_url,
                recipient_profile=profile,
                open_browser=open_browser_url if getattr(args, "open_browser", False) else None,
                announce_copy=_announce_guard_device_connect_copy,
                wait_timeout_seconds=int(getattr(args, "wait_timeout_seconds", 180) or 180),
            )
        except (ValueError, RuntimeError, OSError, http.client.HTTPException) as error:
            message = str(error)
            if not message.startswith(("Turn on Clusters", "Use a separate Guard profile")):
                message = "Could not connect this inbox. Try again from your Cluster invitation."
            print(message, file=sys.stderr)
            return 1
        _emit("connect", {"status": "inbox_authorized"}, getattr(args, "json", False))
        return 0
    payload, exit_code = _build_guard_device_connect_payload(
        store=store,
        connect_url=args.connect_url,
        use_browser_oauth=not headless,
        open_device_browser=headless and bool(getattr(args, "open_browser", False)),
        wait_timeout_seconds=int(getattr(args, "wait_timeout_seconds", 180) or 180),
        announce_copy=None if getattr(args, "json", False) else _announce_guard_device_connect_copy,
        ci_safe=ci_safe if headless else False,
        machine_label=machine_label if headless else None,
        home_dir=context.home_dir if context is not None else None,
        workspace_dir=context.workspace_dir if context is not None else workspace,
        cloud_workspace_id=getattr(args, "cloud_workspace", None),
        cloud_actions_declined=bool(getattr(args, "no_cloud_actions", False)),
    )
    if payload is None:
        return exit_code
    payload = apply_connect_time_cloud_review_consent(
        args=args,
        store=store,
        guard_home=guard_home or store.guard_home,
        payload=payload,
        exit_code=exit_code,
    )
    _emit("connect", payload, getattr(args, "json", False))
    return exit_code


def _run_guard_disconnect_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    store = _require_guard_store(store)
    try:
        payload = run_guard_disconnect_command(
            store=store,
            revoke_cloud_grant=bool(getattr(args, "revoke_cloud_grant", False)),
            now=_now(),
        )
    except (RuntimeError, TimeoutError, urllib.error.URLError, http.client.HTTPException) as error:
        if getattr(args, "json", False):
            _emit("disconnect", {"status": "error", "error": str(error)}, True)
        else:
            print(str(error), file=sys.stderr)
        return 1
    _emit("disconnect", payload, getattr(args, "json", False))
    return 0


def _run_guard_bridge_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    store = _require_guard_store(store)
    poll_interval = getattr(args, "poll_interval", 10) or 10
    guard_url = getattr(args, "guard_url", None)
    dry_run = getattr(args, "dry_run", False)

    backend = None
    telegram_token = getattr(args, "telegram_token", None)
    telegram_chat_id = getattr(args, "telegram_chat_id", None)
    webhook_url = getattr(args, "webhook_url", None)
    webhook_include_artifact_details = getattr(args, "webhook_include_artifact_details", False)
    hermes_chat_id = getattr(args, "hermes_chat_id", None)

    if telegram_token and telegram_chat_id:
        backend = TelegramBackend(telegram_token, telegram_chat_id)
    elif webhook_url:
        backend = WebhookBackend(
            webhook_url,
            include_artifact_details=webhook_include_artifact_details,
        )
    elif hermes_chat_id:
        backend = HermesBackend(hermes_chat_id)

    bridge_config = BridgeConfig(guard_url=guard_url, poll_interval=poll_interval, dry_run=dry_run)
    bridge = GuardBridge(config=bridge_config, store=store, backend=backend)
    bridge.run()
    return 0


def _run_guard_sync_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    store = _require_guard_store(store)
    context = _require_guard_context(context)
    try:
        auth_context = _cloud_guard_sync_auth_context(store)
        # The stale AIBOM UX tells users to run `hol-guard sync`; default sync must
        # therefore enter the due-gated inventory refresh path. `--deep` forces an
        # immediate foreground AIBOM refresh even when the recent-sync throttle would
        # otherwise skip it.
        force_aibom = bool(getattr(args, "deep", False))
        from .progress import GuardProgress

        with GuardProgress(total=2, title="Guard Sync") as bar:
            bar.step("Syncing receipts, Guard events, and inventory to Guard Cloud...")
            payload = sync_local_guard_cloud_proof(
                store,
                auth_context=auth_context,
                home_dir=context.home_dir,
                workspace_dir=context.workspace_dir,
                include_aibom=True,
                force_aibom=force_aibom,
            )
            bar.step("Syncing supply chain state...")
            with suppress(GuardSyncNotConfiguredError, RuntimeError):
                payload["supply_chain"] = _validated_supply_chain_sync_payload(
                    sync_supply_chain_cloud_state(
                        store,
                        auth_context=auth_context,
                        workspace_dir=context.workspace_dir,
                    )
                )
            with suppress(OSError, PermissionError, RuntimeError, ValueError):
                if user_health_status(context.guard_home)["enabled"] is True and user_health_report_due(
                    context.guard_home
                ):
                    payload["health_lease"] = run_user_health_cadence(context.guard_home)
            bar.done("Sync complete")
    except (GuardSyncAuthorizationExpiredError, GuardSyncNotConfiguredError) as error:
        message = _guard_sync_failure_message(error)
        if getattr(args, "json", False):
            _emit("sync", {"synced": False, "error": message}, True)
        else:
            print(message, file=sys.stderr)
        return 1
    except GuardCloudSyncBusyError:
        # The background service holds the sync lock while it syncs, so a busy
        # lock is a sync already under way rather than a failure.
        if getattr(args, "json", False):
            _emit("sync", {"synced": False, "in_progress": True, "error": GUARD_SYNC_IN_PROGRESS_MESSAGE}, True)
        else:
            print(GUARD_SYNC_IN_PROGRESS_MESSAGE, file=sys.stderr)
        return 1
    except RuntimeError as error:
        if getattr(args, "json", False):
            _emit("sync", {"synced": False, "error": str(error)}, True)
        else:
            print(str(error), file=sys.stderr)
        return 1
    _emit("sync", payload, getattr(args, "json", False))
    return 0


def _run_guard_health_leases_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    **_kwargs: object,
) -> int:
    resolved_guard_home = guard_home or resolve_guard_home(getattr(args, "guard_home", None))
    command = str(args.health_leases_command)
    try:
        if command == "enable":
            payload = configure_user_health_leases(resolved_guard_home, enabled=True)
        elif command == "disable":
            payload = configure_user_health_leases(resolved_guard_home, enabled=False)
        elif command == "report":
            payload = run_user_health_cadence(resolved_guard_home)
        else:
            payload = user_health_status(resolved_guard_home)
    except (OSError, PermissionError, RuntimeError, ValueError):
        payload: dict[str, object] = {
            "schemaVersion": "hol-guard-user-health-status.v1",
            "ok": False,
            "error": "user_health_operation_failed",
            "assuranceLevel": "user-managed",
        }
        _emit("health-leases", payload, bool(getattr(args, "json", False)))
        return 1
    _emit("health-leases", payload, bool(getattr(args, "json", False)))
    return 0


def _run_guard_cloud_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    store = _require_guard_store(store)
    config = _require_guard_config(config)
    cloud_command = getattr(args, "cloud_command", None)
    if cloud_command == "sync-intel":
        try:
            payload = _validated_supply_chain_sync_payload(sync_supply_chain_bundle(store))
        except (GuardSyncNotConfiguredError, RuntimeError) as error:
            message = (
                _guard_sync_failure_message(error) if isinstance(error, GuardSyncNotConfiguredError) else str(error)
            )
            # The network bundle has its own endpoint; a supply-chain failure
            # must not stop it refreshing.
            network_protection = sync_network_protection_bundle_best_effort(store)
            if getattr(args, "json", False):
                _emit(
                    "cloud-sync-intel",
                    {"synced": False, "error": message, "network_protection": network_protection},
                    True,
                )
            else:
                print(message, file=sys.stderr)
            return 1
        payload["supply_chain"] = build_local_supply_chain_posture(store, config, now=_now())
        payload["network_protection"] = sync_network_protection_bundle_best_effort(store)
        _emit("cloud-sync-intel", payload, getattr(args, "json", False))
        return 0
    if cloud_command == "status":
        from .cloud_status import build_cloud_status_payload, render_cloud_status_text

        payload = build_cloud_status_payload(
            store,
            guard_config=config,
            now=_now(),
            fetch_cloud=not bool(getattr(args, "offline", False)),
        )
        if getattr(args, "json", False):
            _emit("cloud-status", payload, True)
        else:
            print(render_cloud_status_text(payload))
        return 0
    print("cloud subcommand is required", file=sys.stderr)
    return 2


def _run_guard_supply_chain_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    store = _require_guard_store(store)
    config = _require_guard_config(config)
    supply_chain_command = getattr(args, "supply_chain_command", None)
    if supply_chain_command == "support-matrix":
        from ..shim_probe import _PACKAGE_SHIM_PROBE_ARGS
        from ..shims import package_shim_supported_managers

        managers = package_shim_supported_managers()
        probe_managers = set(_PACKAGE_SHIM_PROBE_ARGS.keys())
        entries = [
            {
                "manager": manager,
                "has_probe_args": manager in probe_managers,
            }
            for manager in managers
        ]
        payload: dict[str, object] = {
            "managers": list(managers),
            "entries": entries,
            "source": "hol-guard/src/codex_plugin_scanner/guard/shims.py::_PACKAGE_SHIM_COMMANDS",
        }
        _emit("supply-chain-support-matrix", payload, getattr(args, "json", False))
        return 0
    workspace_dir = workspace or Path.cwd()
    if supply_chain_command == "scan":
        payload, exit_code = build_workspace_scan_payload(
            store=store,
            config=config,
            workspace_dir=workspace_dir,
            now=_now(),
        )
        _emit("supply-chain-scan", payload, getattr(args, "json", False))
        return exit_code
    if supply_chain_command == "audit":
        before_workspace = getattr(args, "before_workspace", None)
        after_workspace = getattr(args, "after_workspace", None)
        payload, exit_code = build_workspace_audit_payload(
            store=store,
            config=config,
            workspace_dir=workspace_dir,
            now=_now(),
            command_name="audit",
            sbom_paths=tuple(str(item) for item in getattr(args, "sbom", []) if isinstance(item, str)),
            ci=bool(getattr(args, "ci", False)),
            fail_on=str(getattr(args, "fail_on", "high")),
            before_workspace_dir=(
                Path(str(before_workspace)).expanduser() if isinstance(before_workspace, str) else None
            ),
            after_workspace_dir=(Path(str(after_workspace)).expanduser() if isinstance(after_workspace, str) else None),
        )
        _emit("supply-chain-audit", payload, getattr(args, "json", False))
        return exit_code
    if supply_chain_command == "sync":
        auth_context: dict[str, object] | None = None
        try:
            auth_context = _cloud_guard_sync_auth_context(store)
            payload = _validated_supply_chain_sync_payload(
                sync_supply_chain_cloud_state(
                    store,
                    auth_context=auth_context,
                    workspace_dir=workspace_dir,
                )
            )
        except (GuardSyncAuthorizationExpiredError, GuardSyncNotConfiguredError) as error:
            message = _guard_sync_failure_message(error)
            if getattr(args, "json", False):
                _emit("supply-chain-sync", {"synced": False, "error": message}, True)
            else:
                print(message, file=sys.stderr)
            return 1
        except GuardSyncNotAvailableError as error:
            if getattr(args, "json", False):
                _emit("supply-chain-sync", {"synced": False, "error": str(error)}, True)
            else:
                print(str(error), file=sys.stderr)
            return 1
        except RuntimeError as error:
            # A stale bundle is recoverable. Retry through the same bounded
            # repair coordinator before showing an error to the user.
            try:
                repaired = repair_sync_intelligence(store, workspace_dir=workspace_dir)
            except Exception:
                repaired = None
            if isinstance(repaired, dict) and repaired:
                try:
                    retry_payload = _validated_supply_chain_sync_payload(
                        sync_supply_chain_cloud_state(
                            store,
                            auth_context=auth_context,
                            workspace_dir=workspace_dir,
                        )
                    )
                except RuntimeError:
                    retry_payload = None
                if isinstance(retry_payload, dict) and not _sync_has_failed_audits(retry_payload):
                    retry_payload["automatic_repair"] = True
                    retry_payload["supply_chain"] = build_local_supply_chain_posture(store, config, now=_now())
                    _emit("supply-chain-sync", retry_payload, getattr(args, "json", False))
                    return 0
            message = (
                f"{error}\n"
                "Repair path: run `hol-guard supply-chain repair`. "
                "If Guard Cloud needs pairing, run `hol-guard connect` first."
            )
            if getattr(args, "json", False):
                _emit(
                    "supply-chain-sync",
                    {
                        "synced": False,
                        "error": str(error),
                        "next_steps": [
                            {"command": "hol-guard supply-chain repair", "title": "Repair and retry"},
                            {"command": "hol-guard connect", "title": "Reconnect Guard Cloud"},
                        ],
                    },
                    True,
                )
            else:
                print(message, file=sys.stderr)
            return 1
        payload["supply_chain"] = build_local_supply_chain_posture(store, config, now=_now())
        if _sync_has_failed_audits(payload):
            print("Guard Cloud sync completed with failed workspace audits.", file=sys.stderr)
            return 1
        _emit("supply-chain-sync", payload, getattr(args, "json", False))
        return 0
    if supply_chain_command == "repair":
        try:
            from ..routes.supply_chain_calls import repair_all

            payload = repair_all(
                store,
                {
                    "home_dir": getattr(args, "home", None),
                    "payload": {
                        "workspace_dir": str(workspace_dir) if workspace_dir is not None else None,
                        "install_missing": False,
                    },
                },
            )
        except Exception as error:
            message = (
                f"Guard could not refresh supply-chain protection: {error}\n"
                "Retry with `hol-guard supply-chain repair` after reconnecting with `hol-guard connect`."
            )
            if getattr(args, "json", False):
                _emit(
                    "supply-chain-repair",
                    {
                        "repaired": False,
                        "error": str(error),
                        "next_steps": [
                            {"command": "hol-guard connect", "title": "Reconnect Guard Cloud"},
                            {"command": "hol-guard supply-chain repair", "title": "Retry repair"},
                        ],
                    },
                    True,
                )
            else:
                print(message, file=sys.stderr)
            return 1
        payload = dict(payload) if isinstance(payload, dict) else {}
        result = payload.get("result")
        if isinstance(result, dict):
            payload = result
        payload.setdefault("repaired", False)
        payload.setdefault("next_steps", [])
        _emit("supply-chain-repair", payload, getattr(args, "json", False))
        return 0 if payload.get("repaired") is True else 1
    if supply_chain_command == "explain":
        payload, exit_code = build_supply_chain_explain_payload(
            store=store,
            config=config,
            workspace_dir=workspace_dir,
            package_spec=str(args.package),
            ecosystem=str(args.ecosystem),
            now=_now(),
        )
        _emit("supply-chain-explain", payload, getattr(args, "json", False))
        return exit_code
    print("supply-chain subcommand is required", file=sys.stderr)
    return 2


def _run_guard_service_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    store = _require_guard_store(store)
    service_command = getattr(args, "service_command", None)
    if service_command == "login":
        payload, exit_code = _guard_service_login_payload(args=args, store=store)
        _emit("service-login", payload, getattr(args, "json", False))
        return exit_code
    if service_command == "sync":
        try:
            payload = _guard_service_sync_payload(store)
        except (GuardSyncNotConfiguredError, RuntimeError) as error:
            message = (
                _guard_service_sync_failure_message(error)
                if isinstance(error, GuardSyncNotConfiguredError)
                else str(error)
            )
            if getattr(args, "json", False):
                _emit("service-sync", {"synced": False, "error": message}, True)
            else:
                print(message, file=sys.stderr)
            return 1
        _emit("service-sync", payload, getattr(args, "json", False))
        return 0
    if service_command == "status":
        payload = _guard_service_status_payload(store)
        _emit("service-status", payload, getattr(args, "json", False))
        return 0
    print("service subcommand is required", file=sys.stderr)
    return 2


def _run_guard_device_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    store = _require_guard_store(store)
    command = getattr(args, "device_command", None)
    now = _now()
    if command == "show":
        payload: dict[str, object] = {"device": store.get_device_metadata()}
        _emit("device", payload, getattr(args, "json", False))
        return 0
    if command == "rotate":
        metadata = store.rotate_installation_id(now)
        store.add_event("device_rotated", {"installation_id": metadata["installation_id"]}, now)
        _emit("device", {"device": metadata, "rotated": True}, getattr(args, "json", False))
        return 0
    if command == "label":
        label_command = getattr(args, "device_label_command", None)
        if label_command != "set":
            print("device label subcommand is required", file=sys.stderr)
            return 2
        metadata = store.set_device_label(getattr(args, "label", ""), now)
        store.add_event("device_labeled", {"device_label": metadata["device_label"]}, now)
        _emit("device", {"device": metadata, "updated": True}, getattr(args, "json", False))
        return 0
    print("device subcommand is required", file=sys.stderr)
    return 2


def _run_guard_daemon_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
) -> int:
    return _dispatch_guard_daemon_command(
        args,
        guard_home=guard_home,
        workspace=workspace,
        context=context,
        store=store,
        output_stream=output_stream,
        error_stream=error_stream,
    )


def _run_guard_commands_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    store = _require_guard_store(store)
    commands_command = getattr(args, "commands_command", None)
    if commands_command == "status":
        _emit("commands", command_queue_status(store), getattr(args, "json", False))
        return 0
    if commands_command == "enable":
        # The words as typed, unexpanded: the runtime reads the group name and
        # the comma-joined lists, so only one side decides what a grant carries.
        operations = tuple(str(value) for value in getattr(args, "operations", []))
        try:
            capability = issue_command_capability(
                store,
                operations=operations,
                supported_operations=SUPPORTED_COMMAND_OPERATIONS,
                ttl_seconds=int(getattr(args, "expires_in_days", 30)) * 24 * 60 * 60,
            )
        except CommandCapabilityError as error:
            _emit(
                "commands",
                {"status": "error", "error": error.code},
                getattr(args, "json", False),
            )
            return 2
        _emit(
            "commands",
            {
                "status": "enabled" if capability.get("enabled") is True else "issued_disabled",
                "capability": capability,
                "daemon_restart_required": True,
                "restart_command": "hol-guard daemon repair",
            },
            getattr(args, "json", False),
        )
        return 0
    if commands_command == "approve":
        job_id = str(getattr(args, "job_id", ""))
        if getattr(args, "confirm", None) != job_id:
            _emit(
                "commands",
                {"status": "error", "error": "confirmation_mismatch", "job_id": job_id},
                getattr(args, "json", False),
            )
            return 2
        try:
            result = approve_pending_command(store, job_id)
        except CommandCapabilityError as error:
            _emit(
                "commands",
                {"status": "error", "error": error.code, "job_id": job_id},
                getattr(args, "json", False),
            )
            return 2
        _emit("commands", {"status": "approved", **result}, getattr(args, "json", False))
        return 0
    if commands_command == "revoke":
        capability = revoke_command_capability(store)
        _emit(
            "commands",
            {"status": "revoked", "capability": capability},
            getattr(args, "json", False),
        )
        return 0
    print("commands subcommand is required", file=sys.stderr)
    return 2


__all__ = [
    "_run_guard_bridge_command",
    "_run_guard_cloud_command",
    "_run_guard_commands_command",
    "_run_guard_connect_command",
    "_run_guard_daemon_command",
    "_run_guard_device_command",
    "_run_guard_disconnect_command",
    "_run_guard_health_leases_command",
    "_run_guard_login_command",
    "_run_guard_remote_pair_command",
    "_run_guard_service_command",
    "_run_guard_supply_chain_command",
    "_run_guard_sync_command",
]
