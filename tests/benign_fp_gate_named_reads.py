"""Files outside the workspace that contained-read gate cases name."""

from __future__ import annotations

import os
from pathlib import Path


def write_named_read_files(folder: Path) -> None:
    """One ordinary file beside each shape the named-read grant refuses."""
    folder.mkdir(mode=0o700)
    (folder / ".hidden").mkdir()
    (folder / "run.log").write_text("step one\nstep two\n", encoding="utf-8")
    (folder / "credentials.json").write_text("{}\n", encoding="utf-8")
    (folder / ".hidden" / "run.log").write_text("step one\n", encoding="utf-8")
    # Assembled here so no scanner reads this source as holding a key.
    armor = "PRIVATE KEY-----"
    (folder / "pasted.log").write_text(f"-----BEGIN {armor}\nAAAA\n-----END {armor}\n", encoding="utf-8")
    (folder / "cut-off.log").write_text(f"-----BEGIN {armor}\nAAAA\n", encoding="utf-8")
    (folder / "linked.log").symlink_to(folder / "run.log")
    (folder / "first.log").write_text("shared\n", encoding="utf-8")
    os.link(folder / "first.log", folder / "second.log")
