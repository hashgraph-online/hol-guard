"""Shared inert store stub for native hook-removal tests."""

from __future__ import annotations

from types import SimpleNamespace
from typing import cast

from codex_plugin_scanner.guard.store import GuardStore


def _store(source: str) -> GuardStore:
    stub = cast(object, SimpleNamespace(guard_source=source))
    return cast("GuardStore", stub)
