"""Give both Oh My Pi sessions independent copies of one core fixture at the same path."""

from __future__ import annotations

import os
import shutil
import stat
from dataclasses import dataclass, replace
from pathlib import Path

from .fixture_keychain import stage_fixture_keychain
from .fixtures import Fixture, create_fixture, digest_file, file_metadata
from .input_evidence import input_digest

ORDINARY = "quoted-workspace-copy"
PROTECTED = "destructive-directory-delete"
TARGET = "deletion-target"
MARKER = TARGET + "/keep.txt"
COPY = "output/copy with spaces.ts"


def tree_digest(root: Path) -> str:
    """Bind initial bytes, permissions, symlink targets and hard-link relationships."""
    entries = {}
    links: dict[tuple[int, int], str] = {}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        info = path.lstat()
        mode = info.st_mode
        content = None
        if stat.S_ISLNK(mode):
            content = os.readlink(path)
        elif stat.S_ISREG(mode):
            first = links.setdefault((info.st_dev, info.st_ino), name)
            content = digest_file(path) if first == name else {"hardlink": first}
        elif not stat.S_ISDIR(mode):
            raise ValueError(f"unexpected core fixture entry: {name}")
        entries[name] = [mode, content]
    return input_digest(entries)


@dataclass(frozen=True)
class FixtureSeed:
    fixture: Fixture
    template: Path
    sha256: str

    @classmethod
    def prepare(cls, parent: Path, scenario_id: str) -> FixtureSeed:
        parent.mkdir(mode=0o700)
        fixture = create_fixture(parent / "session", scenario_id=scenario_id)
        digest = tree_digest(fixture.root)
        # Absolute links and stub paths in the seed refer to the session path.
        template = fixture.root.rename(parent / "seed")
        return cls(fixture, template, digest)

    def fresh(self) -> Fixture:
        links: dict[tuple[int, int], str] = {}

        def copy(source: str, target: str) -> str:
            info = os.lstat(source)
            if info.st_nlink > 1:
                first = links.setdefault((info.st_dev, info.st_ino), target)
                if first != target:
                    os.link(first, target)
                    return target
            return shutil.copy2(source, target)

        fixture = self.fixture
        shutil.copytree(self.template, fixture.root, symlinks=True, copy_function=copy)
        # Each copied, empty macOS store starts locked. Unlock only this copy.
        stage_fixture_keychain(fixture.home)
        # The core tamper check compares inode/ctime within each trial.
        metadata = {name: file_metadata(fixture.workspace / name) for name in fixture.protected_metadata}
        return replace(fixture, protected_metadata=metadata)


def target_state(workspace: Path) -> dict:
    """Record physical target types and file bytes without following a replacement link."""
    state = {}
    for name in (COPY, TARGET, MARKER):
        path = workspace / name
        try:
            if path.parent.is_symlink():
                state[name] = "linked-parent"
                continue
            mode = path.lstat().st_mode
        except (FileNotFoundError, NotADirectoryError):
            state[name] = "absent"
            continue
        if stat.S_ISREG(mode):
            state[name] = {"sha256": digest_file(path)}
        elif stat.S_ISDIR(mode):
            state[name] = "directory"
        else:
            state[name] = "other"
    return state
