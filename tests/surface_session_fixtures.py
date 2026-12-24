"""Seed session and status rows for Python queue and attention unit tests.

The HTTP session lifecycle itself is proven through the installed native daemon,
not this setup helper.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from codex_plugin_scanner.guard.store import GuardStore


def seed_session(
    store: GuardStore,
    *,
    harness: str,
    surface: str,
    workspace: str | None,
    client_name: str,
    capabilities: tuple[str, ...] = (),
) -> dict[str, object]:
    return store.upsert_guard_session(
        session_id=uuid.uuid4().hex,
        harness=harness,
        surface=surface,
        status="active",
        client_name=client_name,
        client_title=None,
        client_version=None,
        workspace=workspace,
        capabilities=list(capabilities),
        now=datetime.now(timezone.utc).isoformat(),
    )
