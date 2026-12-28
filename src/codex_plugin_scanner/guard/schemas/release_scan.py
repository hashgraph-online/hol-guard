"""Read a bounded export without invoking Git. Native binding verifies the complete tree."""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

from ...models import ScanOptions, ScanResult
from ...release_measurement import PackageMeasurement, ReleaseSource, _measure
from ...scanner import scan_plugin
from .consumer_mode import _contract_for_scan

_LIMIT = 4 * 1024 * 1024


def _read(name: str, budget: int, parent: int | None = None, *, static_export: bool = False) -> tuple[bytes, bool]:
    metadata = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > budget:
        raise ValueError
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as handle:
        opened = os.fstat(handle.fileno())
        if not os.path.samestat(metadata, opened) or not stat.S_ISREG(opened.st_mode):
            raise ValueError
        if parent is not None and not static_export and opened.st_mode & 0o111:
            raise ValueError
        data = handle.read(budget + 1)
        if len(data) != opened.st_size or len(data) > budget:
            raise ValueError
        return data, bool(opened.st_mode & stat.S_IXUSR)


def _frame(path: str, data: bytes, executable: bool) -> tuple[str, str]:
    # The native verifier reserves colon prefixes and checks the decoded Git blob and mode.
    if ":" in path:
        raise ValueError
    if b"\0" not in data:
        try:
            return (":x:" if executable else "") + path, data.decode("utf-8")
        except UnicodeDecodeError:
            pass
    return (":X:" if executable else ":b:") + path, data.hex()


def _files(root: Path, *, static_export: bool = False) -> tuple[tuple[str, bytes, bool], ...]:
    files: list[tuple[str, bytes, bool]] = []
    budget = _LIMIT
    entries = 0

    def visit(name: str, prefix: str, parent: int | None, depth: int) -> None:
        nonlocal entries, budget
        if depth > 32:
            raise ValueError
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            with os.scandir(fd) as directory:
                for entry in directory:
                    if depth == 1 and entry.name == ".git":
                        continue
                    entries += 1
                    path = prefix + entry.name
                    if entries > 4096 or len(path) > 512 or not path.isascii():
                        raise ValueError
                    if entry.is_dir(follow_symlinks=False):
                        visit(entry.name, path + "/", fd, depth + 1)
                    else:
                        if len(files) >= 2048:
                            raise ValueError
                        budget -= len(path) + 2
                        data, executable = _read(entry.name, budget, fd, static_export=static_export)
                        budget -= len(data)
                        files.append((path, data, executable))
        finally:
            os.close(fd)

    visit(str(root), "", None, 1)
    return tuple(files)


def _source(commit: Path, files: tuple[tuple[str, bytes, bool], ...]) -> ReleaseSource:
    commit_bytes, _ = _read(str(commit), 65536)
    return ReleaseSource(commit_bytes.decode("utf-8"), tuple(_frame(*entry) for entry in files))


def measured_scan(
    target: Path, revision: str, commit: Path, options: ScanOptions, *, checkout_name: str | None = None
) -> tuple[ScanResult, PackageMeasurement, str]:
    """Scan the verified copy, never the mutable working tree or its Git metadata."""
    if os.name != "posix" or len(revision) not in (40, 64):
        raise ValueError
    files = _files(target, static_export=checkout_name is not None)
    source = _source(commit, files)
    measurement = _measure(source, revision, static_export=checkout_name is not None)
    if measurement is None:
        raise ValueError
    with tempfile.TemporaryDirectory(prefix="guard-scan-") as temporary:
        display = target.absolute()
        if checkout_name is not None:
            if Path(checkout_name).name != checkout_name or checkout_name in ("", ".", ".."):
                raise ValueError
            # Root skills validate their name against the installation directory.
            display = Path(checkout_name if any(name == "SKILL.md" for name, _, _ in files) else "source")
        root = Path(temporary) / (display.name if display.name not in ("", ".", "..") else "source")
        root.mkdir()
        for name, content, _ in files:
            if name.startswith("/") or ".." in name.split("/"):
                raise ValueError
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as output:
                output.write(content)
        scan = scan_plugin(root, options=options)
        scanned = str(root.resolve())
        if sorted(_files(root)) != sorted((path, data, False) for path, data, _ in files):
            raise ValueError
    return scan, measurement, scanned


def scan_release(target: Path, revision: str, commit: Path, mode: str) -> dict[str, object]:
    options = ScanOptions(cisco_skill_scan=mode, cisco_mcp_scan=mode)
    scan, measurement, scanned = measured_scan(target, revision, commit, options)
    result = _contract_for_scan(target.absolute(), scan, None, options, scanned_root=scanned)
    context = result.get("scanner_context")
    if not isinstance(context, dict) or context.get("schema_version") != "guard.local-scan-context.v1":
        raise ValueError
    identity = context.get("source")
    if not isinstance(identity, dict) or identity.get("binding") != "local-only":
        raise ValueError
    identity.update(
        binding="git-snapshot", source_revision=revision, package_digest=measurement.binding()["measuredSha256"]
    )
    return result
