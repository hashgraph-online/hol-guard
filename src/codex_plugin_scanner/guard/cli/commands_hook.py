"""Guard CLI hook command entrypoint."""

# ruff: noqa: F403

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from ..native_payload_facts import _expired_cli_input, native_cli_hook_input, native_cli_hook_stdin
from ._commands_shared import *
from .commands_hook_native_authority import route_native_hook
from .commands_support_hook_payload import _load_hook_payload
from .commands_support_hook_payload_loader import read_hook_payload_text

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
    runtime_harness = getattr(args, "runtime_harness", None)
    if isinstance(runtime_harness, str) and runtime_harness.strip():
        args.harness = runtime_harness.strip()
    else:
        args.harness = resolve_runtime_hook_harness(args.harness)
    event_file = getattr(args, "event_file", None)
    captured_text = None
    started_at = time.monotonic()
    native_input = native_cli_hook_input(event_file=event_file, started_at=started_at) if event_file else None
    if native_input is None:
        capture = native_cli_hook_stdin(started_at=started_at) if not event_file and input_text is None else None
        if capture is not None and capture.admitted is not None:
            admitted_payload, admission, started_at = capture.admitted
            native_input = admitted_payload, admission
        elif capture is not None and capture.text is None:
            native_input = _expired_cli_input({}, started_at)
        else:
            captured_text = (
                capture.text if capture is not None else read_hook_payload_text(event_file, input_text=input_text)
            )
            if not event_file:
                started_at = time.monotonic()
            native_input = native_cli_hook_input(raw_text=captured_text, started_at=started_at)
    if native_input is None:
        payload = _load_hook_payload(event_file, captured_text=captured_text, harness=args.harness, normalize=False)
        admission = None
    else:
        payload, admission = native_input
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
