"""``hol-guard secrets``: the native runtime's ``secrets`` command.

``metadata``, ``set``, ``delete`` and ``exec`` all run in the native runtime, which reads the
arguments, prints its own help, reads a value only from standard input with echo off and writes
the answer. This module only finds the runtime and hands every word over with the terminal
attached, so a value never passes through Python.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from typing import TextIO


def configure_guard_secrets_parser(
    guard_subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    # The native runtime reads every word, options included, and prints its own help.
    parser = guard_subparsers.add_parser(
        "secrets",
        help="Manage guarded secret references",
        add_help=False,
        prefix_chars="\x00",
    )
    parser.add_argument("secrets_args", nargs=argparse.REMAINDER)


def run_secrets_command(
    args: argparse.Namespace,
    *,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
) -> int:
    from ..native_runtime import native_runtime_status

    stream = output_stream if output_stream is not None else sys.stdout
    errors = error_stream if error_stream is not None else sys.stderr
    words = list(getattr(args, "secrets_args", None) or [])
    status = native_runtime_status()
    if not status.available or not status.compatible or status.identity is None:
        message = "The HOL Guard native runtime is required."
        if "--json" in words:
            print(
                json.dumps({"ok": False, "error": {"code": "native_runtime_unavailable", "message": message}}),
                file=stream,
            )
        else:
            print(f"native_runtime_unavailable: {message}", file=errors)
        return 2
    completed = subprocess.run([str(status.identity.path), "secrets", *words], check=False)
    return completed.returncode
