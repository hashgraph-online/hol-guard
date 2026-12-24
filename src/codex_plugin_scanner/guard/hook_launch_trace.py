"""What one native launcher said about its child before it stopped answering.

An announced launch writes one line before it starts the child and one naming
the child's process group after. Silence is never proof of an unstarted child
after a lost launcher: a later path or capability is not the executed file.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field

# Set on the launcher alone; its child's environment comes from the request. An
# earlier runtime ignores it, where it would refuse an unknown request field.
ANNOUNCE_VARIABLE = "HOL_GUARD_HOOK_LAUNCH_ANNOUNCE"
# Longer than any launch line, far shorter than an answer worth reading twice.
LAUNCH_LINE_LIMIT = 512


@dataclass(eq=False, slots=True)
class LaunchTrace:
    """One launch as its client saw it; read again until its child is accounted for."""

    windows_job: bool = False
    process: subprocess.Popen[bytes] | None = field(default=None, repr=False)
    output_ended: bool = False
    starting: bool = False
    child_pid: int | None = None

    def take_line(self, line: bytes) -> bool:
        """Record ``line`` when it is a launch line; ``False`` for the answer itself."""
        if len(line) >= LAUNCH_LINE_LIMIT or not line.endswith(b"\n"):
            return False
        try:
            value = json.loads(line)
        except ValueError:
            return False
        stage = value.get("launch") if isinstance(value, dict) else None
        if stage == "starting":
            self.starting = True
            return True
        if stage != "started":
            return False
        self.starting = True
        pid = value.get("pid")
        if type(pid) is int and pid > 1:
            self.child_pid = pid
        return True

    def child_ended(self) -> bool:
        """Whether the launcher's own exit already proves no child is left."""
        if self.process is None or self.process.poll() is None or not self.output_ended:
            return False
        # Only a started child in a non-breakaway, kill-on-close Windows job
        # is proven ended by the launcher's exit. POSIX group numbers give no
        # proof that every original descendant has ended.
        return self.windows_job and self.starting and self.child_pid is not None


__all__ = ["ANNOUNCE_VARIABLE", "LAUNCH_LINE_LIMIT", "LaunchTrace"]
