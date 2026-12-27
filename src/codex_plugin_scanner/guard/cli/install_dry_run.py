"""Dry-run helpers for Guard harness install flows."""

from __future__ import annotations

from collections.abc import Sequence

from ..harness_context import HarnessContext
from ..store import GuardStore
from .install_commands import _legacy_harness_setup_plan
from .install_targets import _resolve_targets
from .native_install_preview import native_install_preview


def build_managed_install_plan(
    requested_harness: str | Sequence[str] | None,
    install_all: bool,
    context: HarnessContext,
    store: GuardStore,
) -> dict[str, object]:
    targets = _resolve_targets("install", requested_harness, install_all, context, store)
    auto_detected = not requested_harness or install_all
    native = native_install_preview("connect", targets, context, dry_run=True, auto_detected=auto_detected)
    if native is not None:
        return native
    plans = [_legacy_harness_setup_plan("connect", harness, context, dry_run=True) for harness in targets]
    payload: dict[str, object] = {
        "dry_run": True,
        "setup_plans": plans,
        "auto_detected": auto_detected,
    }
    if len(plans) == 1:
        payload["setup_plan"] = plans[0]
        payload.update(plans[0])
    return payload


__all__ = ["build_managed_install_plan"]
