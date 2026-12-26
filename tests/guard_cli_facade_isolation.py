"""Patch CLI facade names that sticky-sync into hook modules."""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
from types import ModuleType
from typing import Any


def isolate_terminal_block_patches(monkeypatch: Any, unexpected: Callable[..., object], *, launcher: str) -> None:
    from codex_plugin_scanner.guard.cli import _commands_shared as shared
    from codex_plugin_scanner.guard.cli import commands as commands_module
    from codex_plugin_scanner.guard.cli import commands_support_interaction as interaction
    from codex_plugin_scanner.guard.codex_hook_launch_runtime import LAUNCHER_ARGS

    for module in (commands_module, shared):
        monkeypatch.setattr(module, "ensure_guard_daemon", unexpected)
        monkeypatch.setattr(module, "queue_blocked_approvals", unexpected)
        monkeypatch.setattr(module, "wait_for_approval_requests", unexpected)
    monkeypatch.setattr(interaction, "wait_for_approval_requests", unexpected)
    real_run = commands_module.subprocess.run
    launcher_path = Path(launcher).resolve()

    def run_launcher(command: object, *args: Any, **kwargs: Any) -> object:
        # Publication needs the native launcher to build the contained sink command.
        if (
            isinstance(command, list)
            and tuple(command[1:]) == LAUNCHER_ARGS
            and isinstance(command[0], str)
            and Path(command[0]).resolve() == launcher_path
        ):
            return real_run(command, *args, **kwargs)  # type: ignore[call-overload]
        raise AssertionError("blocked request must not launch a tool subprocess")

    monkeypatch.setattr(commands_module.subprocess, "run", run_launcher)


def restore_cli_facade_approval_hooks() -> None:
    from codex_plugin_scanner.guard.approvals import queue_blocked_approvals, wait_for_approval_requests
    from codex_plugin_scanner.guard.cli.commands_support import _sync_namespace
    from codex_plugin_scanner.guard.native_daemon_manage import ensure_guard_daemon

    restored = {
        "ensure_guard_daemon": ensure_guard_daemon,
        "queue_blocked_approvals": queue_blocked_approvals,
        "wait_for_approval_requests": wait_for_approval_requests,
    }
    _sync_namespace(restored)
    prefix = "codex_plugin_scanner.guard.cli."
    for module in tuple(sys.modules.values()):
        if module is None:
            continue
        module_name = getattr(module, "__name__", "")
        if not module_name.startswith(prefix):
            continue
        for attr, value in restored.items():
            if hasattr(module, attr):
                setattr(module, attr, value)


_FACADE_MODULE = "codex_plugin_scanner.guard.cli.commands"
_FACADE_NAMES = {
    "_SYNCED_CALLS",
    "_EXPORTED_EXCLUSIONS",
    "_build_guard_device_connect_payload",
    "_facade_module",
    "_finalize_guard_connect_payload",
    "_headless_approval_resolver",
    "_iter_facade_overrides",
    "_parser",
    "_refresh_cloud_policy_bundle",
    "_support_overrides",
    "_support",
    "add_guard_parser",
    "add_guard_root_parser",
    "run_guard_command",
}


def _facade_module() -> ModuleType:
    return sys.modules[_FACADE_MODULE]


def _iter_facade_overrides(_support: ModuleType) -> dict[str, object]:
    module = _facade_module()
    overrides: dict[str, object] = {}
    for name, value in vars(module).items():
        if name.startswith("__") or name in _FACADE_NAMES:
            continue
        if hasattr(_support, name) and value is not getattr(_support, name):
            overrides[name] = value
    return overrides


@contextmanager
def _support_overrides() -> Iterator[None]:
    from codex_plugin_scanner.guard.cli import commands_support as _support

    overrides = _iter_facade_overrides(_support)
    if not overrides:
        yield
        return
    missing = object()
    export_map, module_export_names = _support._build_export_map(overrides)
    override_names = set(overrides)
    targets: list[tuple[ModuleType, set[str]]] = [(_support, set(export_map))]
    for module in _support._SOURCE_MODULES:
        affected_names = {
            name for name in export_map if name not in module_export_names[module] or name in override_names
        }
        targets.append((module, affected_names))
    # The compatibility hook modules are intentionally lazy and therefore are
    # not members of ``commands_support._SOURCE_MODULES``.  When an explicit
    # oracle test has imported one, propagate facade monkeypatches into that
    # already-loaded module for the duration of the scoped call.  Do not
    # import the compatibility surface here: production hook startup must
    # remain independent of the Python evaluator.
    compatibility_prefix = f"{_facade_module().__package__}.commands_hook_"
    known_targets = {id(module) for module, _ in targets}

    def _compatibility_targets(skip: set[int]) -> list[tuple[ModuleType, set[str]]]:
        found: list[tuple[ModuleType, set[str]]] = []
        for module in tuple(sys.modules.values()):
            if module is None or id(module) in skip:
                continue
            module_name = getattr(module, "__name__", "")
            if not module_name.startswith(compatibility_prefix):
                continue
            affected_names = {name for name in override_names if hasattr(module, name)}
            if affected_names:
                found.append((module, affected_names))
        return found

    for module, affected_names in _compatibility_targets(known_targets):
        targets.append((module, affected_names))
    snapshots = [
        (module, {name: getattr(module, name, missing) for name in affected_names})
        for module, affected_names in targets
    ]
    try:
        _support._sync_namespace(overrides)
        # ``_sync_namespace`` knows only about the eager support registry;
        # apply the same scoped values to any lazy compatibility modules we
        # discovered above.
        for module, affected_names in targets:
            for name in affected_names:
                if name in export_map:
                    setattr(module, name, export_map[name])
        yield
    finally:
        for module, bindings in snapshots:
            for name, value in bindings.items():
                if value is missing:
                    if hasattr(module, name):
                        delattr(module, name)
                else:
                    setattr(module, name, value)
        # A compatibility module imported for the first time inside the scoped
        # window bound the override values at import time and is absent from
        # the entry snapshots, so its captured bindings would outlive the
        # window. Reset only the names still bound to an override value.
        snapshotted = {id(module) for module, _ in snapshots}
        for module, affected_names in _compatibility_targets(snapshotted):
            for name in affected_names:
                if getattr(module, name, missing) is export_map[name]:
                    setattr(module, name, getattr(_support, name))


@contextmanager
def scoped_guard_cli_overrides(monkeypatch: Any, module: ModuleType) -> Iterator[None]:
    """Retain legacy monkeypatch behavior only in tests using the real facade.

    Installed entrypoints and subprocesses do not import this helper.
    """
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is None or not any(value is facade for value in vars(module).values()):
        yield
        return

    def scoped(function: Callable[..., object], *, resolver: bool = False) -> Callable[..., object]:
        @wraps(function)
        def call(*args: Any, **kwargs: Any) -> object:
            with _support_overrides():
                result = function(*args, **kwargs)
            if resolver and callable(result):
                return scoped(result)
            return result

        return call

    # The facade exposes some wrapped calls lazily. Scope them on lookup,
    # rather than installing a wrapper under the exported name (which would
    # be mistaken for a real override by _iter_facade_overrides).
    original_getattr = facade.__getattr__

    def scoped_getattr(name: str) -> Any:
        value = original_getattr(name)
        return scoped(value) if name in facade._SYNCED_CALLS else value

    monkeypatch.setattr(facade, "__getattr__", scoped_getattr)

    call_names = (
        "run_guard_command",
        "_build_guard_device_connect_payload",
        "_finalize_guard_connect_payload",
        "_headless_approval_resolver",
        "_refresh_cloud_policy_bundle",
    )
    package_cache: tuple[ModuleType, object, object] | None = None
    for name in call_names:
        original = getattr(facade, name)
        replacement = scoped(original, resolver=name == "_headless_approval_resolver")
        if name == "run_guard_command":
            # The package lazily caches this export. Replace an existing cache
            # only; do not load the facade for tests that never use it.
            guard = sys.modules.get("codex_plugin_scanner.guard")
            if guard is not None:
                package_cache = (guard, original, replacement)
                if vars(guard).get(name) is original:
                    monkeypatch.setattr(guard, name, replacement)
        for alias, value in tuple(vars(module).items()):
            if value is original:
                monkeypatch.setattr(module, alias, replacement)
        monkeypatch.setattr(facade, name, replacement)
    try:
        yield
    finally:
        if package_cache is not None:
            guard, original, replacement = package_cache
            if vars(guard).get("run_guard_command") is replacement:
                # A test may first resolve the lazy export while patched.
                vars(guard)["run_guard_command"] = original
