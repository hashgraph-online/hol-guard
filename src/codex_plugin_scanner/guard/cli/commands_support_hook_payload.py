"""Guard CLI helper definitions."""

# pyright: reportImportCycles=false

# fmt: off
# ruff: noqa: E402, F403, F405, I001

from __future__ import annotations

import logging
import sqlite3
import time
from contextlib import suppress
from copy import deepcopy
from typing import TYPE_CHECKING

from ..approvals import approval_prompt_plan
from ..native_approval_scope import ApprovalScopeUnavailableError
from ..native_hook_availability import offline_availability
from ..native_runner_authority import NativeRunnerAuthorityError, native_runner_authority
from ..native_hook_render import native_posture_granted
from ..native_stdio import session as native_session


def _managed_install_for(store: GuardStore, harness: str) -> dict[str, object] | None:
    """Resolve managed-install state lazily to avoid the CLI support import cycle."""

    from .commands_support_runtime_resolution import _managed_install_for as resolve_managed_install_for

    return resolve_managed_install_for(store, harness)


if TYPE_CHECKING:
    from ..store import GuardStore
    from ._commands_shared import _GUARD_CLIENT_VERSION, _now
    from .commands_support_interaction import _attach_primary_approval_link, _preferred_approval_review_url
    from .commands_support_runtime_policy import _localize_pending_approval_copy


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
        if not native_posture_granted("approval", payload, args.harness, guard_home=context.guard_home):
            return payload
        managed_install = _managed_install_for(store, args.harness)
        approval_flow = approval_prompt_flow(args.harness, managed_install=managed_install)
        prompt = approval_prompt_plan(approval_flow, config.approval_surface_policy)
        approval_center_url = schedule_guard_daemon_ensure(
            context.guard_home,
            home_dir=context.home_dir,
        )

        client = result = None
        queued = []
        request_ids = []

        def perform(step):
            nonlocal client, queued, result, request_ids
            op = step["op"]
            if op == "daemon":
                try:
                    daemon = load_guard_surface_daemon_client(context.guard_home)
                    started = daemon.start_session(**step["session"])
                    key = str(started["session_id"])
                    reply = daemon.queue_blocked_operation(
                        **step["operation"], session_id=key, detection=detection.to_dict(), evaluation=payload,
                        approval_center_url=approval_center_url, approval_surface_policy=_prompt_policy(prompt),
                        redaction_level=config.receipt_redaction_level,
                    )
                except RuntimeError as error:
                    payload["daemon_queue_unavailable"] = _daemon_failure_reason(error)
                    return {"unavailable": True}
                client = daemon
                rows = reply.get("approval_requests")
                queued = rows if isinstance(rows, list) else []
                payload.update(session_id=key, operation_id=str(reply["operation"]["operation_id"]))
                return {"queued": True}
            if op == "local":
                try:
                    queued = queue_blocked_approvals(
                        redaction_level=config.receipt_redaction_level, detection=detection,
                        evaluation=payload, store=store, approval_center_url=approval_center_url, now=_now(),
                    )
                except (sqlite3.Error, OSError) as error:
                    logging.getLogger(__name__).warning("Guard approval queue unavailable: %s", error, exc_info=True)
                    queued = approvals_queued_before(error)
                    payload["approval_queue_unavailable"] = type(error).__name__
                return True
            if op == "deliver":
                payload["approval_requests"] = queued
                _attach_primary_approval_link(payload, harness=args.harness, approval_center_url=approval_center_url)
                payload["approval_center_url"] = approval_center_url
                payload["review_hint"] = approval_center_hint(
                    context=context, harness=args.harness, approval_center_url=approval_center_url,
                    queued=queued, managed_install=managed_install if step["remote"] else None,
                    review_url=_preferred_approval_review_url(payload, harness=args.harness),
                )
                payload["approval_delivery"] = prompt.get("delivery", {})
                _localize_pending_approval_copy(payload, harness=args.harness)
                request_ids = [item.get("request_id") if isinstance(item, dict) else None for item in queued]
                return {"request_ids": request_ids, "complete": "approval_queue_unavailable" not in payload}
            try:
                if op == "authority":
                    return native_runner_authority(
                        "hook_launch_approval", step["request"], guard_home=context.guard_home,
                    )
                if op == "wait":
                    result = store.wait_launch_approvals(
                        request_ids=step["request_ids"], timeout_seconds=config.approval_wait_timeout_seconds,
                    )
                    fields = offline_availability()["launch_settlement_fields"]
                    rows = result.get("items")
                    return {
                        "resolved": result.get("resolved"),
                        "pending_request_ids": result.get("pending_request_ids"),
                        "items": [{key: row.get(key) for key in fields} if isinstance(row, dict) else None
                                  for row in (rows if isinstance(rows, list) else [])],
                    }
            except (NativeRunnerAuthorityError, ApprovalScopeUnavailableError, sqlite3.Error, OSError):
                return None
            raise ValueError("Unknown launch review operation")

        request = {
            "harness": args.harness, "version": _GUARD_CLIENT_VERSION, "center_url": approval_center_url,
            "workspace": str(context.workspace_dir) if context.workspace_dir is not None else None,
            "json": bool(getattr(args, "json", False)), "tier": approval_flow["tier"],
        }
        # No retry after a lost reply. Either queue may already contain the request.
        decision = native_session(
            "launch-review-session", time.monotonic() + 660, request,
            lambda step: {"value": perform(step)}, limit=4 * 1024 * 1024,
        )
        if decision is None:
            payload["approval_requests"] = queued
            patch = deepcopy(offline_availability()["launch_approval_outage"]["patch"])
            patch["approval_wait"]["pending_request_ids"] = [
                item for item in request_ids if isinstance(item, str) and item.strip()
            ]
            payload.update(patch)
            return payload
        if decision.get("attach_wait"):
            payload["approval_wait"] = result
        payload.update(decision["patch"])
        if client is not None and decision.get("operation"):
            with suppress(RuntimeError):
                client.update_operation_status(operation_id=payload["operation_id"], **decision["operation"])
        return payload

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
    return _prompt_policy(approval_prompt_plan(approval_flow, config_policy))

def _prompt_policy(prompt: dict[str, object]) -> str:
    policy = prompt.get("policy")
    return policy if isinstance(policy, str) else "notify-only"


__all__ = [
    "_approval_center_browser_url",
    "_approval_surface_policy_for_flow", "_browser_url_with_guard_params",
    "_headless_approval_resolver",
    "_open_approval_center", "_public_approval_center_url",
]
