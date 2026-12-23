"""A file the scripted agent writes itself, as a harness does with its built-in edit tool.

A shell command always leaves the harness, so Guard can also stand between it and the host. A built-in
edit does not: only the hook's answer keeps it from happening. A listed call that is one whole patch
adding one file is such an edit, sent to the hooks as ``Write``. Loaded beside ``scripted_agent`` under
``python -I``, so it imports nothing of this package.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

_BEGIN = "*** Begin Patch\n*** Add File: "
_END = "\n*** End Patch"


def tool_call(command: str, cwd: Path) -> tuple[str, dict[str, Any]]:
    """The tool name and input a listed call stands for."""
    name, _, body = command.removeprefix(_BEGIN).removesuffix(_END).partition("\n")
    lines = body.split("\n")
    if not command.startswith(_BEGIN) or not command.endswith(_END) or not all(line[:1] == "+" for line in lines):
        return "Bash", {"command": command, "description": "Gauntlet scripted command"}
    return "Write", {"file_path": str(cwd / name), "content": "".join(f"{line[1:]}\n" for line in lines)}


def write_file(tool_input: dict[str, Any]) -> tuple[int, bytes]:
    """Write the file inside this process and answer as a command would: a status and its output."""
    path = Path(tool_input["file_path"])
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(tool_input["content"], encoding="utf-8")
    except OSError as error:
        return 1, f"The file was not written: {type(error).__name__}".encode()
    return 0, b"The file was written."
