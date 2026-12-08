"""The protection posture an intercepted package command runs under.

A user can set one harness to Watch while the rest stay protected. The package
shim learns which harness ran a command only from the signed-parent check in
``runtime.package_protect_projection``; when that check names no harness, the
global posture applies unchanged.
"""

from __future__ import annotations

from collections.abc import Callable

from .config import GuardConfig
from .harness_posture import config_for_harness, harness_posture_override
from .runtime.package_protect_projection import package_posture_candidate, signed_parent_is

ConfigProvider = Callable[[], GuardConfig]


def package_posture_config(
    config: GuardConfig | None,
    current_config_provider: ConfigProvider | None,
    *,
    package_shim: bool,
) -> tuple[GuardConfig | None, ConfigProvider | None]:
    """``config`` and its refresh provider as the verified harness sees them.

    Only a request from the package shim is attributed: any other wrapped
    command keeps the global posture. The process walk runs only when the
    harness named by the environment has a posture of its own, and at most
    once, so every other request pays nothing. Each re-read after an approval
    wait applies the overrides it reads, so one added or removed during the
    wait is honored.
    """

    if not package_shim or config is None:
        return config, current_config_provider
    named: list[str | None] = []
    signed: dict[str, bool] = {}

    def view(current: GuardConfig) -> GuardConfig:
        if not (current.harness_postures or {}):
            return current
        if not named:
            named.append(package_posture_candidate())
        harness = named[0]
        if harness is None or harness_posture_override(current, harness) is None:
            return current
        if harness not in signed:
            signed[harness] = signed_parent_is(harness)
        return config_for_harness(current, harness) if signed[harness] else current

    if current_config_provider is None:
        return view(config), None
    provider = current_config_provider

    def harness_view() -> GuardConfig:
        current = provider()
        return view(current) if isinstance(current, GuardConfig) else current

    return view(config), harness_view


__all__ = ["package_posture_config"]
