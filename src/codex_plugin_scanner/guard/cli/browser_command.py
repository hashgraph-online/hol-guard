"""``hol-guard browser``: the native runtime's ``browser`` command.

``explain``, ``report-prompt``, ``why``, ``status``, ``sites`` and ``grants`` all run in the native runtime,
which reads the arguments, prints its own help, asks before a change and writes the answer. This
module only finds the runtime and the Guard home and hands every word over with the terminal
attached.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from typing import TextIO


def configure_guard_browser_parser(
    guard_subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    # The native runtime reads every word, options included, and prints its own help.
    parser = guard_subparsers.add_parser(
        "browser",
        help="Inspect browser tool calls, sessions, remembered sites and grants",
        add_help=False,
        prefix_chars="\x00",
    )
    parser.add_argument("browser_args", nargs=argparse.REMAINDER)


def run_browser_command(
    args: argparse.Namespace,
    *,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
) -> int:
    from ..config import resolve_guard_home
    from ..native_runtime import native_runtime_status
    from .runtime_forward import _guard_home_argument, _MissingHomeError

    stream = output_stream if output_stream is not None else sys.stdout
    errors = error_stream if error_stream is not None else sys.stderr
    forwarded = list(getattr(args, "browser_args", None) or [])
    default_home = getattr(args, "guard_home", None) or getattr(args, "home", None)
    try:
        words, raw_home = _guard_home_argument(forwarded, default_home)
    except _MissingHomeError:
        return _refuse("invalid_request", "--guard-home needs a folder.", "--json" in forwarded, stream, errors)
    status = native_runtime_status()
    if not status.available or not status.compatible or status.identity is None:
        message = "The HOL Guard native runtime is required."
        return _refuse("native_runtime_unavailable", message, "--json" in words, stream, errors)
    if not {"-h", "--help"} & set(words) and words:
        words[:0] = ["--guard-home", str(resolve_guard_home(raw_home))]
    completed = subprocess.run([str(status.identity.path), "browser", *words], check=False)
    return completed.returncode


def _refuse(code: str, message: str, as_json: bool, stream: TextIO, errors: TextIO) -> int:
    if as_json:
        print(json.dumps({"ok": False, "error": {"code": code, "message": message}}), file=stream)
    else:
        print(f"{code}: {message}", file=errors)
    return 2
