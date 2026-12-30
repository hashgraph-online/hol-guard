"""Reads the line Guard registers for a Codex hook back into its words."""

from __future__ import annotations

import base64
import os
import re
import shlex

WINDOWS_GUARD = "codex-hook-guard-v1.cmd"


def _long_path(token: str) -> str:
    """The path an 8.3 short name stands for; any other word stays."""

    import ctypes

    if "~" not in token:
        return token
    buffer = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetLongPathNameW(token, buffer, len(buffer))  # type: ignore[attr-defined]
    return buffer.value if 0 < length < len(buffer) else token


def split_windows_hook_line(command: str) -> list[str]:
    """Words of a PowerShell call of quoted literals, or of a line both shells read."""

    if command.startswith("&"):
        return [word.replace("''", "'") for word in re.findall(r"'((?:[^']|'')*)'", command)]
    return command.split(" ")


def registered_hook_tokens(command: str) -> list[str]:
    """Every word of a registered line, the guard around the hook included."""

    if os.name != "nt":
        return shlex.split(command)
    return [_long_path(word) for word in split_windows_hook_line(command)]


def guarded_hook_argv(command: str) -> list[str]:
    """Guard's own argv from a registered line, without the guard around it."""

    tokens = registered_hook_tokens(command)
    if tokens[0].endswith(WINDOWS_GUARD):
        return tokens[1:]
    return tokens[6:] if tokens[3:4] == ["hol-guard-hook"] else tokens


def decode_bridge_config_argument(argument: str) -> str:
    """Test-side inverse of the renderer; the runtime's own decoder is native."""

    if argument.startswith("{"):
        return argument
    return base64.urlsafe_b64decode(argument + "=" * (-len(argument) % 4)).decode("utf-8")
