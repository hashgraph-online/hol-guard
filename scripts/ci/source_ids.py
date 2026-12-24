"""Tell Cargo which files changed since main saved its compiler state.

Cargo compares file dates, and a checkout dates every file to the minute it was
made, so all of them look changed. Here the content decides. Main records an id
for every file and directory it built from. A pull request compares its own ids
with that record right before it builds: what is identical gets an old date, and
everything else gets the current one. Cargo then skips the crates whose inputs
are all identical and rebuilds the others.

The ids are the ones Git keeps, so nothing has to be read twice. Files that Git
does not track, or that differ from the commit, are hashed where they lie.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

# Written next to the state that was built from these files.
RECORD = "source-ids.json"
# Older than any build, and not so old that a tool refuses it.
UNCHANGED = 1_500_000_000
# Build outputs, and Python's own cache, which holds dates.
IGNORED = (":(exclude,glob)rust/target/**", ":(exclude,glob)**/__pycache__/**")
SYMLINK = "120000"
# They decide the line endings a checkout writes, which the ids do not show.
ATTRIBUTES = ".gitattributes"


def _git(root: Path, *arguments: str, stdin: str | None = None) -> str:
    # Git writes bytes and may meet any file name; surrogates carry those through.
    result = subprocess.run(
        ["git", *arguments],
        cwd=root,
        check=True,
        stdout=subprocess.PIPE,
        input=None if stdin is None else stdin.encode("utf-8", "surrogateescape"),
    )
    return result.stdout.decode("utf-8", "surrogateescape")


def _listed(output: str) -> list[str]:
    return [entry for entry in output.split("\0") if entry]


def file_ids(root: Path, paths: Sequence[str] = ()) -> dict[str, str]:
    """Map each file on disk, under the given paths or anywhere, to its content id."""
    scope = ("--", *(paths or (".",)), *IGNORED)
    ids = {}
    for entry in _listed(_git(root, "ls-files", "-z", "--stage", *scope)):
        described, _, name = entry.partition("\t")
        mode, content, _stage = described.split(" ")
        ids[name] = f"{mode} {content}"
    # The index describes the commit. These files may hold something else.
    differing = _listed(_git(root, "diff-files", "-z", "--name-only", *scope))
    differing += _listed(_git(root, "ls-files", "-z", "--others", *scope))
    hashed = []
    for name in sorted(set(differing)):
        mode = ids.pop(name, "untracked").split(" ")[0]
        path = root / name
        if path.is_file() and not path.is_symlink() and "\n" not in name:
            hashed.append((name, mode))
        elif path.is_symlink():
            linked = os.fsencode(os.readlink(path))
            digest = hashlib.sha1(b"blob %d\0" % len(linked) + linked, usedforsecurity=False)
            ids[name] = f"{SYMLINK} {digest.hexdigest()}"
        elif path.exists():
            # Never equal to anything, so nothing is skipped because of it.
            ids[name] = f"unknown {time.time_ns()}"
    if hashed:
        contents = _git(root, "hash-object", "--stdin-paths", stdin="".join(f"{name}\n" for name, _ in hashed))
        for (name, mode), content in zip(hashed, contents.splitlines(), strict=True):
            ids[name] = f"{mode} {content}"
    return ids


def directory_ids(files: Mapping[str, str]) -> dict[str, str]:
    """Map each directory to an id of every name and content below it."""
    below: dict[str, list[str]] = {}
    for name in sorted(files):
        parent = name
        while parent:
            parent = parent.rpartition("/")[0]
            below.setdefault(parent, []).append(f"{name}\0{files[name]}\0")
    return {
        name: hashlib.sha256("".join(entries).encode("utf-8", "surrogateescape")).hexdigest()
        for name, entries in below.items()
        if name
    }


def source_ids(root: Path) -> dict[str, str]:
    files = file_ids(root)
    return {**files, **directory_ids(files)}


def key(root: Path, patterns: Iterable[str]) -> str:
    """Digest the files under some paths, for the name of an exact cache entry."""
    paths = [pattern.removesuffix("/**") for pattern in patterns]
    files = file_ids(root, [*paths, f":(glob)**/{ATTRIBUTES}"])
    listed = json.dumps(sorted(files.items()), separators=(",", ":"))
    return hashlib.sha256(listed.encode()).hexdigest()


def _attributes(ids: Mapping[str, str]) -> dict[str, str]:
    return {name: content for name, content in ids.items() if name.rpartition("/")[2] == ATTRIBUTES}


def _unchanged(root: Path, ids: Mapping[str, str], records: Sequence[Mapping[str, str]]) -> set[str]:
    if any(_attributes(recorded) != _attributes(ids) for recorded in records):
        return set()
    unchanged = {name for name, content in ids.items() if all(entry.get(name) == content for entry in records)}
    # Cargo reads the date of the file behind a link, so a link that changed
    # makes everything it points at look changed too.
    links = [root / name for name in ids.keys() - unchanged if (root / name).is_symlink()]
    targets = {Path(os.path.realpath(link)) for link in links}
    if targets:
        base = Path(os.path.realpath(root))
        unchanged = {name for name in unchanged if targets.isdisjoint((base / name, *(base / name).parents))}
    return unchanged


def record(root: Path, profile: Path) -> None:
    """Note what main built from, next to the state of that build."""
    (profile / RECORD).write_text(json.dumps({"time": time.time(), "ids": source_ids(root)}), encoding="utf-8")


def date_sources(root: Path, profiles: Iterable[Path]) -> int:
    """Date every file by whether it changed since the state in these profiles.

    Several states can lie side by side. A file counts as unchanged only when
    each of them was built from the same content. Returns how many did.
    """
    records = []
    for profile in profiles:
        if (profile / RECORD).is_file():
            records.append(json.loads((profile / RECORD).read_text(encoding="utf-8")))
        elif (profile / ".fingerprint").is_dir():
            # A state of unknown origin: treat every file as changed.
            records.append({"time": 0, "ids": {}})
    if not records:
        return 0
    # The other machine's clock may run ahead, and a changed file has to be
    # newer than everything in the state.
    changed = max(time.time(), *(entry["time"] + 1 for entry in records))
    ids = source_ids(root)
    unchanged = _unchanged(root, ids, [entry["ids"] for entry in records])
    dated = 0
    for name in ids:
        path = root / name
        # A link may lead out of the checkout, where no date may change.
        if path.is_symlink() or not path.exists():
            continue
        dated += name in unchanged
        date = UNCHANGED if name in unchanged else changed
        os.utime(path, (date, date))
    return dated


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print the exact content key of some paths.")
    parser.add_argument("patterns", nargs="+", help="a file, or a directory followed by /**")
    print(f"sources={key(Path.cwd(), parser.parse_args(argv).patterns)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
