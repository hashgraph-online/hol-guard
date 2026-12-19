"""Guard CLI hook command entrypoint."""

# ruff: noqa: F403

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from ..native_payload_facts import _expired_cli_input, native_cli_hook_input, native_cli_hook_stdin
from ._commands_shared import *
from .commands_hook_native_authority import route_native_hook

if TYPE_CHECKING:
    import argparse
    from pathlib import Path
    from typing import TextIO

    from ..config import GuardConfig
    from ..harness_context import HarnessContext
    from ..runtime.harness_attribution import resolve_runtime_hook_harness
    from ..store import GuardStore
    from ._commands_shared import _require_guard_context, _require_guard_store


def _run_guard_hook_command(
    args: argparse.Namespace,
    *,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    context: HarnessContext | None = None,
    store: GuardStore | None = None,
    config: GuardConfig | None = None,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    # The router hands every command the loaded config; the hook review reads
    # its own policy snapshot instead.
    del config
    if guard_home is None:
        raise RuntimeError("Guard home is required")
    context = _require_guard_context(context)
    store = _require_guard_store(store)
    requested_harness = args.harness
    event_file = getattr(args, "event_file", None)
    started_at = time.monotonic()
    if event_file:
        payload, admission = native_cli_hook_input(
            event_file=event_file, started_at=started_at, requested_harness=requested_harness
        )
    elif input_text is not None:
        payload, admission = native_cli_hook_input(
            raw_text=input_text.strip(), started_at=started_at, requested_harness=requested_harness
        )
    else:
        capture = native_cli_hook_stdin(started_at=started_at, requested_harness=requested_harness)
        if capture is not None and capture.admitted is not None:
            payload, admission, started_at = capture.admitted
        elif capture is not None and capture.text is not None:
            started_at = time.monotonic()
            payload, admission = native_cli_hook_input(
                raw_text=capture.text, started_at=started_at, requested_harness=requested_harness
            )
        else:
            payload, admission = _expired_cli_input({}, started_at)
    args.harness = admission.resolved_harness or resolve_runtime_hook_harness(requested_harness)
    return route_native_hook(
        args,
        context=context,
        payload=payload,
        runtime_workspace=workspace,
        store=store,
        output_stream=output_stream,
        admission=admission,
        started_at=started_at,
    )


__all__ = [
    "_run_guard_hook_command",
]
