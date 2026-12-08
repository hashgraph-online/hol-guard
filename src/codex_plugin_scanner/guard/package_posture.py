"""The protection posture an intercepted package command runs under.

A user can set one harness to Watch while the rest stay protected. The package
shim learns which harness ran a command only from the signed-parent check in
``runtime.package_protect_projection``; when that check names no harness, the
global posture applies unchanged.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from .config import GuardConfig
from .harness_posture import config_for_harness
from .runtime.package_protect_projection import resolve_package_posture_harness

ConfigProvider = Callable[[], GuardConfig]


def package_posture_config(
    config: GuardConfig | None,
    current_config_provider: ConfigProvider | None,
) -> tuple[GuardConfig | None, ConfigProvider | None]:
    """``config`` and its refresh provider as the verified harness sees them.

    Both the first evaluation and every re-read after an approval wait use the
    same harness, so a Watch harness never flips back to the global posture
    halfway through one command.
    """

    postures = getattr(config, "harness_postures", None)
    if config is None or not isinstance(postures, Mapping) or not postures:
        return config, current_config_provider
    harness = resolve_package_posture_harness()
    if harness is None:
        return config, current_config_provider
    view = config_for_harness(config, harness)
    if current_config_provider is None:
        return view, None
    provider = current_config_provider

    def harness_view() -> GuardConfig:
        current = provider()
        return config_for_harness(current, harness) if isinstance(current, GuardConfig) else current

    return view, harness_view


__all__ = ["package_posture_config"]
