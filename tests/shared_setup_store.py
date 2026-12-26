"""Share expensive immutable fixture inputs between the test workers of one machine."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest


def shared_root(tmp_path_factory, name: str) -> Path:
    """Return a folder every xdist worker of this run sees, and no other run does."""
    base = tmp_path_factory.getbasetemp()
    # Windows workers keep their own copy: they have no `flock` to coordinate with.
    if os.environ.get("PYTEST_XDIST_WORKER") and os.name != "nt":
        base = base.parent
    root = base / name
    root.mkdir(mode=0o700, exist_ok=True)
    return root


@contextmanager
def exclusive(path: Path) -> Iterator[None]:
    """Hold an operating-system lock that a worker's death releases."""
    with path.open("ab") as stream:
        if os.name != "nt":
            import fcntl

            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        yield


def write_record(path: Path, value: object) -> None:
    """Publish a complete record; a reader never sees a partial one."""
    with tempfile.NamedTemporaryFile("w", dir=path.parent, prefix=".record-", delete=False) as stream:
        json.dump(value, stream)
    os.replace(stream.name, path)


def build_once(root: Path, name: str, build: Callable[[Path], dict]) -> dict:
    """Run `build` in the first worker and give the rest its recorded result.

    A build that raises records nothing, so the next caller starts afresh in a
    new folder and reports its own error.
    """
    record = root / f"{name}.json"
    with exclusive(root / f"{name}.lock"):
        if not record.exists():
            write_record(record, build(Path(tempfile.mkdtemp(prefix=f"{name}-", dir=root))))
    return json.loads(record.read_text(encoding="utf-8"))


def completed_files(directory: Path) -> list[str]:
    """List finished files, never a lease or a partial download."""
    return sorted(
        path.relative_to(directory).as_posix()
        for path in directory.rglob("*")
        if path.is_file() and not any(part.startswith(".") for part in path.relative_to(directory).parts)
    )


def copy_missing(source: Path, destination: Path, names: Iterable[str]) -> None:
    """Give `destination` private copies. The runtime refuses hard-linked pack files."""
    for name in names:
        target = destination / name
        if target.exists():
            continue
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # A copy cut short must never pass for a finished file, so it gets its
        # name last. The dot keeps it out of `completed_files`.
        partial = target.with_name(f".{target.name}.{os.getpid()}.part")
        shutil.copy2(source / name, partial)
        os.replace(partial, target)


def prepared_packs(root: Path, key: object, packs: Path, prepare: Callable[[], dict[str, str]]) -> dict[str, str]:
    """Fill `packs` for one selection; the full preparation runs once per selection.

    `prepare` sees every file an earlier selection already fetched. The runtime
    still checks each digest when it loads the copies.
    """
    files = root / "files"
    record = root / (hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest() + ".json")
    with exclusive(root / "prepare.lock"):
        if not record.exists():
            copy_missing(files, packs, completed_files(files))
            metadata = prepare()
            names = completed_files(packs)
            copy_missing(packs, files, names)
            write_record(record, {"metadata": metadata, "files": names})
            return metadata
    value = json.loads(record.read_text(encoding="utf-8"))
    copy_missing(files, packs, value["files"])
    return value["metadata"]


@pytest.fixture(scope="session")
def shipped_report(tmp_path_factory) -> dict:
    """Scan the checked-in runtime sources once for every test that reads the result."""
    from scripts.ci.runtime_majority_report import DEFAULT_SCOPE, build_report

    repo = Path(__file__).resolve().parents[1]
    root = shared_root(tmp_path_factory, "runtime-majority")
    return build_once(root, "report", lambda _folder: build_report(repo, repo / DEFAULT_SCOPE))
