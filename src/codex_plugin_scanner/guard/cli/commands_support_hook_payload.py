"""Guard CLI helper definitions."""

# pyright: reportImportCycles=false

# fmt: off
# ruff: noqa: E402, F403, F405, I001

from __future__ import annotations

import logging
import sqlite3
from typing import TYPE_CHECKING

from ..native_runner_authority import NativeRunnerAuthorityError, native_runner_authority
from ..native_hook_adapter import UnsupportedHarnessError
from ..native_hook_render import native_evaluation_has_terminal_policy_action


def _coalesce_string(*values: object | None) -> str:
    """Return the first non-empty display value during circular CLI imports."""

    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "unknown-artifact"


def _canonical_harness_name(value: str) -> str:
    """Resolve harness aliases lazily to avoid the CLI support import cycle."""

    from .commands_support_runtime_resolution import (
        _canonical_harness_name as resolve_canonical_harness_name,
    )

    return resolve_canonical_harness_name(value)


def _managed_install_for(store: GuardStore, harness: str) -> dict[str, object] | None:
    """Resolve managed-install state lazily to avoid the CLI support import cycle."""

    from .commands_support_runtime_resolution import _managed_install_for as resolve_managed_install_for

    return resolve_managed_install_for(store, harness)


if TYPE_CHECKING:
    from ..store import GuardStore
    from ._commands_shared import _GUARD_CLIENT_VERSION, _now
    from .commands_support_interaction import _attach_primary_approval_link, _preferred_approval_review_url
    from .commands_support_runtime_policy import _approval_delivery_payload, _localize_pending_approval_copy


from ._commands_shared import *
from .commands_parser_helpers import *
from ..browser_opener import open_browser_url


def _daemon_failure_reason(error: RuntimeError) -> str:
    """Preserve the daemon-failure category and, when present, its message."""
    message = str(error)
    if message:
        return f"{type(error).__name__}: {message}"
    return type(error).__name__

def _headless_approval_resolver(
    *,
    args: argparse.Namespace,
    context: HarnessContext,
    store: GuardStore,
    config,
):
    def resolve(detection, payload):
        # A block or sandbox-required answer is not a question to put to a
        # user, and the resident that produced the evaluation decides that. A
        # resident that cannot answer leaves the verdict standing rather than
        # opening an approval flow that could only reach the wrong outcome.
        terminal = native_evaluation_has_terminal_policy_action(
            args.harness, payload, guard_home=context.guard_home
        )
        if terminal is None or terminal:
            return payload
        managed_install = _managed_install_for(store, args.harness)
        approval_flow = approval_prompt_flow(args.harness, managed_install=managed_install)
        approval_center_url = schedule_guard_daemon_ensure(
            context.guard_home,
            home_dir=context.home_dir,
        )

        def deliver(queued, *, client=None):
            payload["approval_requests"] = queued
            _attach_primary_approval_link(
                payload, harness=args.harness, approval_center_url=approval_center_url,
            )
            payload["approval_center_url"] = approval_center_url
            payload["review_hint"] = approval_center_hint(
                context=context,
                harness=args.harness,
                approval_center_url=approval_center_url,
                queued=queued,
                managed_install=managed_install if client is not None else None,
                review_url=_preferred_approval_review_url(payload, harness=args.harness),
            )
            payload["approval_delivery"] = _approval_delivery_payload(args.harness, managed_install=managed_install)
            _localize_pending_approval_copy(payload, harness=args.harness)
            request_ids = [item.get("request_id") if isinstance(item, dict) else None for item in queued]
            request = {
                "request_ids": request_ids,
                "complete": "approval_queue_unavailable" not in payload,
                "json": bool(getattr(args, "json", False)),
                "tier": approval_flow["tier"],
                "center_url": approval_center_url,
            }
            result = None
            try:
                plan = native_runner_authority("hook_launch_approval", request, guard_home=context.guard_home)
                if not plan["wait"]:
                    payload.update(plan["patch"])
                    return payload
                result = wait_for_approval_requests(
                    store=store,
                    request_ids=plan["request_ids"],
                    timeout_seconds=config.approval_wait_timeout_seconds,
                )
                # Send only settlement fields, never the full store records.
                rows = result.get("items")
                settlement = {
                    "resolved": result.get("resolved"),
                    "pending_request_ids": result.get("pending_request_ids"),
                    "items": [
                        {key: row.get(key) for key in ("request_id", "status", "resolution_action")}
                        if isinstance(row, dict) else None
                        for row in (rows if isinstance(rows, list) else [])
                    ],
                }
                decision = native_runner_authority(
                    "hook_launch_approval", {**request, "result": settlement}, guard_home=context.guard_home,
                )
            except NativeRunnerAuthorityError:
                payload["blocked"] = True
                pending = request_ids if result is None else []
                payload["approval_wait"] = {
                    "resolved": False,
                    "pending_request_ids": [item for item in pending if isinstance(item, str) and item.strip()],
                    "items": [],
                    "reason": "approval_authority_unavailable",
                }
                if client is not None and result is not None:
                    with suppress(RuntimeError):
                        client.update_operation_status(operation_id=payload["operation_id"], status="blocked")
                return payload
            payload["approval_wait"] = result
            payload.update(decision["patch"])
            if client is not None:
                with suppress(RuntimeError):
                    client.update_operation_status(operation_id=payload["operation_id"], **decision["operation"])
            return payload

        def resolve_from_local_queue():
            try:
                queued = queue_blocked_approvals(
                    redaction_level=config.receipt_redaction_level,
                    detection=detection,
                    evaluation=payload,
                    store=store,
                    approval_center_url=approval_center_url,
                    now=_now(),
                )
            except (sqlite3.Error, OSError) as queue_error:
                # A fatal store/IO error (e.g. a quarantined SQLite store) must
                # not abort the deny path: still emit an explicit, empty approval
                # queue so callers always find the key and the action stays
                # blocked pending manual resolution. Programming errors
                # (TypeError/ValueError/AttributeError) still propagate.
                logging.getLogger(__name__).warning(
                    "Guard approval queue unavailable: %s", queue_error, exc_info=True
                )
                queued = approvals_queued_before(queue_error)
                payload["approval_queue_unavailable"] = type(queue_error).__name__
            return deliver(queued)

        try:
            daemon_client = load_guard_surface_daemon_client(context.guard_home)
        except RuntimeError as daemon_load_error:
            # Preserve the daemon-failure category and message through the
            # local-queue fallback so the unresolved launch-validation reason
            # is evidence, not a silently absorbed error.
            payload["daemon_queue_unavailable"] = _daemon_failure_reason(daemon_load_error)
            return resolve_from_local_queue()
        try:
            session = daemon_client.start_session(
                harness=args.harness,
                surface="cli",
                workspace=str(context.workspace_dir) if context.workspace_dir is not None else None,
                client_name="hol-guard",
                client_title="HOL Guard CLI",
                client_version=_GUARD_CLIENT_VERSION,
                capabilities=["approval-resolution", "receipt-view"],
            )
            blocked_operation = daemon_client.queue_blocked_operation(
                session_id=str(session["session_id"]),
                operation_type="run",
                harness=args.harness,
                metadata={"command": f"hol-guard run {args.harness}"},
                detection=detection.to_dict(),
                evaluation=payload,
                approval_center_url=approval_center_url,
                approval_surface_policy=_approval_surface_policy_for_flow(
                    config.approval_surface_policy,
                    approval_flow,
                ),
                open_key=None,
                redaction_level=config.receipt_redaction_level,
            )
        except RuntimeError as daemon_operation_error:
            payload["daemon_queue_unavailable"] = _daemon_failure_reason(daemon_operation_error)
            return resolve_from_local_queue()
        operation = blocked_operation["operation"] if isinstance(blocked_operation.get("operation"), dict) else {}
        queued = (
            blocked_operation["approval_requests"]
            if isinstance(blocked_operation.get("approval_requests"), list)
            else []
        )
        payload["session_id"] = str(session["session_id"])
        payload["operation_id"] = str(operation["operation_id"])
        return deliver(queued, client=daemon_client)

    return resolve

def _open_approval_center(
    approval_center_url: str,
    *,
    store: GuardStore,
    config: GuardConfig,
    open_key: str | None = None,
    force_open: bool = False,
) -> dict[str, object]:
    surface_runtime = GuardSurfaceRuntime(store)
    auth_token = load_guard_daemon_auth_token(store.guard_home)
    browser_url = _approval_center_browser_url(approval_center_url, auth_token)
    open_result = surface_runtime.ensure_surface(
        surface="approval-center",
        approval_center_url=approval_center_url,
        browser_url=browser_url,
        approval_surface_policy=config.approval_surface_policy,
        open_key=open_key or approval_center_url,
        force_open=force_open,
        opener=open_browser_url,
    )
    open_result["browser_url"] = _public_approval_center_url(browser_url) or approval_center_url
    return open_result

def _approval_center_browser_url(approval_center_url: str, auth_token: str | None) -> str | None:
    if auth_token is None:
        return None
    return _browser_url_with_guard_params(approval_center_url, auth_token=auth_token, surface="approval-center")

def _browser_url_with_guard_params(
    url: str,
    *,
    auth_token: str,
    surface: str,
    daemon_url: str | None = None,
) -> str:
    parsed = urllib.parse.urlparse(url)
    fragment_pairs = [
        (key, value)
        for key, value in urllib.parse.parse_qsl(parsed.fragment, keep_blank_values=True)
        if key not in {"guard-token", "guardDaemon"}
    ]
    if daemon_url:
        fragment_pairs.append(("guardDaemon", daemon_url))
    fragment_pairs.append(
        (
            "guard-token",
            build_local_dashboard_session_token(auth_token=auth_token, surface=surface),
        )
    )
    return urllib.parse.urlunparse(parsed._replace(fragment=urllib.parse.urlencode(fragment_pairs)))

def _public_approval_center_url(browser_url: str | None) -> str | None:
    if browser_url is None:
        return None
    parsed = urllib.parse.urlparse(browser_url)
    fragment_pairs = [
        (key, value)
        for key, value in urllib.parse.parse_qsl(parsed.fragment, keep_blank_values=True)
        if key != "guard-token"
    ]
    return urllib.parse.urlunparse(parsed._replace(fragment=urllib.parse.urlencode(fragment_pairs)))

def _approval_surface_policy_for_flow(config_policy: str, approval_flow: dict[str, object]) -> str:
    if approval_flow.get("tier") != "approval-center":
        return "notify-only"
    if approval_flow.get("auto_open_browser") is False:
        return "never-auto-open"
    return config_policy

def _hook_action_envelope(
    *,
    harness: str,
    payload: dict[str, object],
    home_dir: Path,
    workspace: Path | None,
    guard_home: Path | None = None,
) -> GuardActionEnvelope | None:
    try:
        return normalize_harness_payload(
            _canonical_harness_name(harness),
            "PreToolUse",  # Default only. The native adapter reads all event aliases.
            payload,
            workspace=workspace,
            home_dir=home_dir,
            guard_home=guard_home,
        )
    except UnsupportedHarnessError:
        # Which harnesses have an action adapter is the resident's registry.
        # A second list here would quietly withhold the envelope from a
        # harness the adapter had learned, so the answer comes from asking.
        return None

def _action_envelope_json(envelope: GuardActionEnvelope | None) -> dict[str, object] | None:
    return envelope.to_dict() if envelope is not None else None

__all__ = [
    "_action_envelope_json",
    "_approval_center_browser_url",
    "_approval_surface_policy_for_flow", "_browser_url_with_guard_params", "_coalesce_string",
    "_headless_approval_resolver", "_hook_action_envelope",
    "_open_approval_center", "_public_approval_center_url",
]
