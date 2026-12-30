"""Simulated tool launchers for the native replay gates."""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from tests.benign_fp_gate_projects import _write


@contextmanager
def private_fixture_writes() -> Iterator[None]:
    """Keep a permissive login umask from making simulated tools group writable."""
    if sys.platform != "darwin":
        yield
        return
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


# These cases exercise the contained Python runtime, not the development venv
# that uv places on PATH. That venv is outside the fixture's project.
_SYSTEM_PYTHON_HEREDOC_CASES = frozenset(
    {
        "python-heredoc-computed-import-runs-in-eval-sandbox",
        "python-heredoc-with-a-quote-in-a-comment-runs-in-eval-sandbox",
        "python-heredoc-imports-a-lexer-library",
        "neg-python-heredoc-lexer-library-then-home-notes",
    }
)


def heredoc_python_path(case_id: str, search_path: str) -> str | None:
    """Select the real macOS system Python for these specific containment proofs."""
    if sys.platform != "darwin" or case_id.partition("@")[0] not in _SYSTEM_PYTHON_HEREDOC_CASES:
        return None
    # The native planner must still authenticate the Apple developer shim and
    # its forwarded executable. The actual inline execution test proves that
    # this runtime can run these programs inside the read-only profile.
    assert Path("/usr/bin/python3").is_file(), "the macOS gate needs its real system Python"
    return os.pathsep.join(part for part in ("/usr/bin", search_path) if part)


_NATIVE_RUNTIMES = ("node", "bun")


def _write_native(path: Path) -> None:
    """Put a native program that does nothing and succeeds at ``path``."""
    program = next(candidate for candidate in ("/usr/bin/true", "/bin/true") if os.path.isfile(candidate))
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(program, path)


@private_fixture_writes()
def host_tool_path(home: Path, search_path: str) -> str:
    """``search_path`` with the host tools the gates need but a hosted runner cannot offer.

    The native ``bun -e`` proof resolves ``bun`` from PATH, and hosted runners ship no Bun, so a
    stand-in sits where Bun's installer puts it; a real Bun earlier on PATH still wins. Hosted
    runners keep Node in a world-writable ``/usr/local/bin``, which the workspace sandbox refuses
    to execute from, so a package script would stay at review for the host instead of running
    contained. Stand-ins in a version-manager directory the sandbox accepts go first, as a
    developer's own Node does, and the sandbox finds the same file by the same name. Yarn sits beside
    them because a project that runs ``yarn build`` is as ordinary as one that runs ``npm run build``,
    and a runner without Yarn would measure a missing binary rather than Guard. pnpm is there for
    the same reason, and for one of its own: a pnpm case that resolved no pnpm would be contained
    for the absence of the program instead of for the run the case is about, which reads as a pass
    and proves nothing. SQLite sits there
    for the same reason from the other direction: every macOS developer has a ``sqlite3``, but where
    a host keeps it differs, and a hosted runner's copy resolves outside the roots the sandbox
    executes from, so the gate would be measuring that host's package layout rather than the command
    a model ran. The synthetic connector CLIs install into ``~/.local/bin``, which a real login
    shell has on PATH; it goes first so the fixture CLI, not a host program, is the one a grant was
    recorded for. ``uv`` is there for the same reason as SQLite: a runner installs it wherever its
    own setup put it, often a directory the sandbox executes nothing from, so a stand-in sits in
    the Cargo bin directory a developer's own ``uv`` resolves from and the gate measures the
    command rather than the runner's layout. ``fd`` sits beside it because a case that names a
    root ``fd`` never reaches would measure the missing program, which Guard contains for a
    reason the case is not about. Go is the same case once more: a hosted runner keeps
    its toolchain in ``/usr/local/go/bin``, which the sandbox executes nothing from, so ``go test``
    would record that image's layout instead of the setting the case is about.
    ``node`` and ``bun`` are native executables, as every real install has them: the sandbox runs a
    JavaScript runtime only when it is one, so a shell script by that name would stay at review.
    """
    stand_in = "#!/bin/sh\nexit 0\n"
    bun = home / ".bun" / "bin"
    node = home / ".nvm" / "versions" / "node" / "v25.2.1" / "bin"
    sqlite = home / ".asdf" / "installs" / "sqlite" / "3.46.1" / "bin"
    cargo = home / ".cargo" / "bin"
    local_bin = home / ".local" / "bin"
    php = home / ".asdf" / "installs" / "php" / "8.3.6" / "bin"
    ruby = home / ".asdf" / "installs" / "ruby" / "3.3.0" / "bin"
    golang = home / ".asdf" / "installs" / "golang" / "1.23.2" / "bin"
    redis = home / ".asdf" / "installs" / "redis" / "7.4.1" / "bin"
    cloud_sdk = home / "google-cloud-sdk" / "bin"
    tools = (
        (bun, ("bun",)),
        (node, ("node", "npm", "npx", "yarn", "pnpm")),
        (sqlite, ("sqlite3",)),
        # A host rustup proxy sits outside the simulated home on macOS.
        (cargo, ("uv", "fd", "cargo") if sys.platform == "darwin" else ("uv", "fd")),
        # Composer and Bundler install themselves wherever the host's PHP or
        # Ruby setup put them, often a directory the sandbox executes nothing
        # from. The stand-ins sit in version-manager installs, which the sandbox
        # accepts the way it accepts a developer's own, so the gate measures the
        # command rather than this host's package layout.
        (php, ("composer",)),
        (ruby, ("bundle", "bundler")),
        (golang, ("go",)),
        # A developer waiting on a fixture server runs `redis-cli ping`, and
        # whether Guard reads that as a liveness check is the whole question
        # the case asks. A runner with no Redis would answer it with an
        # absent program instead, which Guard contains for a different
        # reason, so a stand-in sits in a version-manager install the way
        # the other clients do.
        (redis, ("redis-cli",)),
        # An unpacked cloud SDK, which is how a developer gets `kubectl` when
        # no package manager owns it. It stays off the returned PATH on
        # purpose: the cases that use it spell the installer's own path, and
        # the gate would not be measuring that spelling if the same name also
        # resolved on PATH.
        (cloud_sdk, ("kubectl",)),
    )
    for directory, names in tools:
        for name in names:
            if name in _NATIVE_RUNTIMES:
                _write_native(directory / name)
            else:
                _write(directory / name, stand_in)
            (directory / name).chmod(0o755)
    return os.pathsep.join(
        [
            str(local_bin),
            str(node),
            str(sqlite),
            str(cargo),
            str(php),
            str(ruby),
            str(golang),
            str(redis),
            search_path,
            str(bun),
        ]
    )
