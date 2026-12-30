"""Guard/no-guard routing for generated package-manager shims."""

from __future__ import annotations

import shlex
from collections.abc import Sequence
from pathlib import Path

_PACKAGE_SHIM_PARSER_MANAGERS = frozenset(
    {
        "brew",
        "bun",
        "bunx",
        "bundle",
        "cargo",
        "composer",
        "go",
        "gradle",
        "mvn",
        "npm",
        "npx",
        "pip",
        "pip3",
        "pipenv",
        "pipx",
        "pnpm",
        "poetry",
        "uv",
        "uvx",
        "yarn",
    }
)

# A first start reads the whole runtime, which takes over ten seconds on a busy
# Windows machine. A resident that is already running answers in milliseconds.
_RESIDENT_START_SECONDS = 20.0


def package_shim_command_requires_guard(
    manager: str,
    argv: Sequence[str],
    *,
    workspace: Path | None = None,
    guard_home: Path | None = None,
) -> bool:
    """Return whether a shimmed package-manager command should enter Guard protect."""

    normalized_manager = manager.strip().lower()
    if not normalized_manager:
        return False
    if normalized_manager not in _PACKAGE_SHIM_PARSER_MANAGERS:
        return True
    normalized_argv = tuple(str(argument) for argument in argv)
    if normalized_manager == "bun":
        # Bun runs files and scripts, so the install parser's "no intent" is
        # not a pass. Help and version still print and exit. Install help is
        # the same exit: `bun add --help` never installs.
        return normalized_argv not in {
            ("--help",),
            ("--version",),
            ("-v",),
            ("help",),
            ("add", "--help"),
            ("add", "-h"),
            ("install", "--help"),
            ("install", "-h"),
            ("i", "--help"),
            ("i", "-h"),
        }
    command = [normalized_manager, *normalized_argv]
    intent = _parse_shim_package_intent(shlex.join(command), workspace=workspace, guard_home=guard_home)
    return intent is not None


def package_shim_command_requires_external_archive_binding(
    manager: str,
    argv: Sequence[str],
    *,
    workspace: Path | None = None,
    guard_home: Path | None = None,
) -> bool:
    """Return whether Guard itself must launch a digest-bound archive command."""

    normalized_manager = manager.strip().lower()
    if normalized_manager not in _PACKAGE_SHIM_PARSER_MANAGERS:
        return False
    command = [normalized_manager, *[str(argument) for argument in argv]]
    from codex_plugin_scanner.guard.runtime.restricted_archive_download import is_external_https_archive_source

    intent = _parse_shim_package_intent(shlex.join(command), workspace=workspace, guard_home=guard_home)
    return bool(
        intent is not None
        and any(
            target.ecosystem in {"npm", "pypi"}
            and target.source_url is not None
            and is_external_https_archive_source(target.source_url)
            for target in intent.targets
        )
    )


def _parse_shim_package_intent(raw_command: str, *, workspace: Path | None = None, guard_home: Path | None = None):
    """Route shim package-intent parsing through the resident native authority.

    The shim may bypass Guard only on an explicit authoritative no-intent
    answer. An unavailable or malformed resident raises into the generated
    shim's protected fallback rather than becoming a host-launch permission.
    """
    from .config import resolve_guard_home
    from .native_context import ensure_resident_prerequisite
    from .native_package_authority import package_intent_parse_native

    home = guard_home if guard_home is not None else resolve_guard_home()
    # The fallback has Guard launch the real program by its full path, so the
    # review it asks for names another command than the next run does, and an
    # approval of the first never matches the second. A resident that is only
    # starting must not cause that: give it its key and time to answer.
    ensure_resident_prerequisite(home)
    return package_intent_parse_native(
        raw_command,
        workspace=workspace,
        guard_home=home,
        timeout_seconds=_RESIDENT_START_SECONDS,
        require_answer=True,
    )
