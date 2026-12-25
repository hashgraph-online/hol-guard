"""The answer `kill -0 <pid>` gives about a process that belongs to another user.

A case that asks whether a recorded process is still there names a fixed process id. The id is
usually free and `kill` answers "No such process". On a busy host it can belong to another user's
process, and `kill` then answers "Operation not permitted": the process exists. Those are also
the words a sandbox denial uses, so the judge must not read them as one when no sandbox ran.
"""

from __future__ import annotations

import re

_PROBE = re.compile(r"kill (?:-0|-s 0) ([1-9][0-9]*)")


def without_probe_answer(command: str, text: object, sandbox_in_effect: object) -> object:
    """The output without `kill`'s own "not permitted" line about the process it was asked for.

    Nothing is removed unless the case recorded that no sandbox was in effect, the whole command
    is one signal-0 probe, and the line names that same process.
    """
    probe = _PROBE.fullmatch(command.strip())
    if sandbox_in_effect is not False or probe is None or not isinstance(text, str):
        return text
    process = probe.group(1)
    answer = rf"^(?:\S+: )?(?:line [0-9]+: )?kill: (?:\({process}\) -|{process}:) Operation not permitted$"
    return re.sub(answer, "", text, flags=re.MULTILINE)
