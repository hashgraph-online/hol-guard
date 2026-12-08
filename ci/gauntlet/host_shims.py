"""Keep a host Guard's package shims out of the processes Gauntlet launches.

A package shim hands a launch to the host's own Guard runtime. A case is
judged by the Guard its fixture installed, so a host shim in front of Bun,
npm or pip would put the host's Guard in the way of the case's own launches
and of every package command the agent runs. The SDK's ``omp`` launcher is
``#!/usr/bin/env bun``, so even ``omp --version`` would reach the host shim.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

_SHIM_DIRECTORY = ("package-shims", "bin")


def _is_shim_directory(entry: str) -> bool:
    parts = Path(os.path.normcase(entry)).parts[-2:]
    return tuple(os.path.normcase(part) for part in parts) == tuple(os.path.normcase(part) for part in _SHIM_DIRECTORY)


def without_package_shims(path: str) -> str:
    """``path`` without the host Guard's package-shim directories."""
    return os.pathsep.join(entry for entry in path.split(os.pathsep) if not _is_shim_directory(entry))


def _real_npm(entry: str) -> bool:
    """Whether ``entry`` holds an ``npm`` that resolves to npm's own ``bin/npm-cli.js``."""
    candidate = Path(entry) / "npm"
    if not (candidate.is_file() and os.access(candidate, os.X_OK)):
        return False
    resolved = Path(os.path.realpath(candidate))
    return resolved.name == "npm-cli.js" and resolved.parent.name == "bin"


def with_real_npm_first(path: str) -> str:
    """``path`` with the first directory holding npm's own launcher ahead of any wrapper.

    A developer shell installed through nvm, Homebrew or the Node installer
    resolves ``npm`` to npm's ``bin/npm-cli.js``. An operator PATH can carry a
    personal wrapper script named ``npm`` ahead of it, which no case models and
    which Guard cannot see through, so every package case would review an
    install a developer's npm runs unreviewed. Windows keeps its PATH: npm
    there is a ``.cmd`` launcher.
    """
    if os.name == "nt":
        return path
    entries = path.split(os.pathsep)
    for index, entry in enumerate(entries):
        if not entry or not (Path(entry) / "npm").exists():
            continue
        if _real_npm(entry):
            return path
        for later, candidate in enumerate(entries[index + 1 :], start=index + 1):
            if candidate and _real_npm(candidate):
                return os.pathsep.join([candidate, *entries[:later], *entries[later + 1 :]])
        return path
    return path


def prepend_path(directory: str, path: str) -> str:
    """``directory`` ahead of ``path``, with no empty entry when ``path`` is empty."""
    return directory + os.pathsep + path if path else directory


def omp_version(executable: str) -> str:
    """``omp --version`` with the host's package shims off PATH."""
    environment = dict(os.environ, PATH=without_package_shims(os.environ.get("PATH", "")))
    return subprocess.check_output([executable, "--version"], text=True, timeout=15, env=environment).strip()
