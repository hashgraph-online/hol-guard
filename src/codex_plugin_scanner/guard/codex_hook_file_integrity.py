"""Validation deadlines and interpreter roots for Guard-managed Codex hooks.

Authenticated manifests establish the expected hook identity. The native
``codex_hook_file_integrity`` kind describes trusted local files for those
manifests and verifies that the live filesystem still matches the
authenticated identity exactly. This module carries the caller's deadline and
the one fact only this interpreter knows: its own package roots.
"""

from __future__ import annotations

import math
import sys
import sysconfig
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from pathlib import Path


class CodexHookIntegrityError(RuntimeError):
    """One stable, non-secret integrity failure suitable for status output."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message

    @classmethod
    def from_reason(cls, kind: str, reason: str) -> CodexHookIntegrityError:
        """Decode a bare reason from an earlier resident using the packaged diagnostics."""
        from .native_hook_availability import offline_availability

        plan = offline_availability()["manifest_refusals"]
        code, message = plan[kind].get(reason, (reason, plan["fallback"]))
        return cls(code, message)


_VALIDATION_DEADLINE: ContextVar[float | None] = ContextVar("codex_hook_validation_deadline", default=None)


def active_hook_validation_deadline() -> float | None:
    return _VALIDATION_DEADLINE.get()


def check_hook_validation_deadline() -> None:
    deadline = active_hook_validation_deadline()
    if deadline is not None and time.monotonic() >= deadline:
        raise CodexHookIntegrityError(
            "codex_hook_validation_deadline_expired",
            "Codex hook identity validation exhausted the operation deadline.",
        )


@contextmanager
def hook_validation_deadline(deadline: float | None) -> Iterator[None]:
    """Carry an I/O budget only; this scope grants no mutation authority.

    Nested legacy validators inherit the original budget. A narrower scope
    may shorten it, but cannot renew it. OS calls are checked on return; this
    does not claim to interrupt a stalled filesystem or identity service.
    """
    if deadline is not None and (isinstance(deadline, bool) or not math.isfinite(deadline)):
        raise CodexHookIntegrityError(
            "codex_hook_validation_deadline_invalid",
            "Codex hook validation budget is invalid.",
        )
    parent = active_hook_validation_deadline()
    effective = parent if deadline is None else deadline if parent is None else min(parent, deadline)
    token = _VALIDATION_DEADLINE.set(effective)
    try:
        check_hook_validation_deadline()
        yield
        check_hook_validation_deadline()
    finally:
        _VALIDATION_DEADLINE.reset(token)


def _python_package_roots() -> tuple[Path, ...]:
    """Resolve interpreter facts using the installer's packaged search list."""
    from .native_hook_availability import offline_availability

    layout = offline_availability()["interpreter_layout"]
    roots: set[Path] = set()

    def collect(value: object) -> None:
        if isinstance(value, str) and value:
            with suppress(OSError, RuntimeError):
                roots.add(Path(value).expanduser().resolve(strict=False))

    try:
        paths = sysconfig.get_paths()
        for key in layout["sysconfig"]:
            collect(paths.get(key))
    except (AttributeError, OSError, ValueError):
        pass

    try:
        import site

        read_sites = getattr(site, "getsitepackages", None)
        locations = read_sites() if callable(read_sites) else ()
        if isinstance(locations, (list, tuple)):
            for location in locations:
                collect(location)
        collect(site.getusersitepackages())
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        pass

    try:
        import codex_plugin_scanner

        source = codex_plugin_scanner.__file__
        if isinstance(source, str) and source:
            roots.add(Path(source).expanduser().resolve(strict=False).parent.parent)
    except (AttributeError, ImportError, OSError, RuntimeError, TypeError, ValueError):
        pass

    for prefix in {sys.prefix, sys.exec_prefix}:
        if not prefix:
            continue
        try:
            base = Path(prefix).expanduser().resolve(strict=False)
        except (OSError, RuntimeError):
            continue
        for suffix in layout["suffixes"]:
            collect(str(base / suffix.format(major=sys.version_info.major, minor=sys.version_info.minor)))

    return tuple(sorted(roots, key=str))


__all__ = ["CodexHookIntegrityError"]
