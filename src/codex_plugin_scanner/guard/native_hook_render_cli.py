"""CLI emission adapter for the resident hook renderer."""

from __future__ import annotations

import json
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path


def native_cli_hook_emit(
    harness: str,
    response: Mapping[str, object],
    *,
    event_name: str,
    guard_home: Path | None = None,
    deadline: float | None = None,
    bridge: bool = False,
    document: bool = False,
    deliver_failure: bool = False,
) -> dict[str, object] | None:
    """Read a daemon answer the way ``hol-guard hook`` prints it."""

    from .native_hook_render import native_render_cli

    try:
        response_json = json.dumps(dict(response), ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError):
        return None
    params: dict[str, object] = {"event_name": event_name, "response_json": response_json}
    if guard_home is not None:
        # The store this command reads. An authority block's recovery line
        # names it, so a person pasting the command repairs this install and
        # not whichever one the bare command would find.
        params["guard_home"] = str(guard_home)
    if bridge:
        params["bridge"] = True
    if document:
        params["document"] = True
        if deliver_failure:
            params["deliver_failure"] = True
        with suppress(RuntimeError):
            params["home_dir"] = str(Path.home())
    rendered = native_render_cli("cli_hook_emit", harness, params, guard_home=guard_home, deadline=deadline)
    return rendered[1] if rendered is not None else None


__all__ = ["native_cli_hook_emit"]
