"""Start a Guard MCP proxy command through the native relay.

The native runtime's ``mcp-relay`` subcommand owns the Guard MCP proxy. A
harness configuration written while the runtime could not relay still names
the Python ``*-mcp-proxy`` command, so that command now rebuilds the
module-form proxy argv and hands it to the relay. Without a runtime that
advertises a relay that never hands back to Python, the command refuses and names the repair instead of
forwarding tool calls unchecked.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

from ..native_hook_bridge import forced_runtime_passed_over, native_hook_bridge_executable

RELAY_FEATURE = "mcp-stdio-relay-no-python-handoff-v1"
_LEGACY_RELAY_FEATURE = "mcp-stdio-relay-v1"
# The preceding stable release already had the no-handoff relay (#8392);
# unlike earlier v1-only builds, its verified wheel can be selected through
# the existing explicit runtime override. Auto selection is unchanged.
_PREVIOUS_STABLE_VERSION = "3.62.0"
_PREVIOUS_STABLE_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
# The preceding release's manifest uses the Rust target triple and wheel
# platform tag; its capabilities report Rust std::env::consts::{ARCH, OS}.
# These six exact pairs are the stable publish matrix (three GitHub-only).
_PREVIOUS_STABLE_TARGETS = {
    "x86_64-unknown-linux-musl": ("x86_64-linux", "manylinux_2_17_x86_64"),
    "aarch64-unknown-linux-musl": ("aarch64-linux", "manylinux_2_17_aarch64"),
    "x86_64-apple-darwin": ("x86_64-macos", "macosx_13_0_x86_64"),
    "aarch64-apple-darwin": ("aarch64-macos", "macosx_11_0_arm64"),
    "x86_64-pc-windows-msvc": ("x86_64-windows", "win_amd64"),
    "aarch64-pc-windows-msvc": ("aarch64-windows", "win_arm64"),
}
RELAY_COMMAND = "mcp-relay"
MODULE_PREFIX = ("-m", "codex_plugin_scanner.cli", "guard")
UNAVAILABLE = (
    "HOL Guard cannot start this MCP server because its native runtime is missing or "
    "cannot relay MCP sessions. Run `hol-guard repair`, then restart the session."
)


_PROGRAM_MISMATCH = (
    "HOL Guard cannot start this MCP server because the selected previous runtime "
    "does not match the installed command-policy catalog. Remove the "
    "HOL_GUARD_NATIVE_BINARY and HOL_GUARD_NATIVE overrides to select the current "
    "bundled runtime, run `hol-guard repair`, then restart the session."
)


class _PreviousRelayProgramMismatchError(RuntimeError):
    """An authenticated previous executable cannot admit the installed program."""


def relay_argv(
    proxy: str,
    args: argparse.Namespace,
    *,
    guard_home: Path,
    server_command: str,
    server_args: list[str],
    server_id: str | None,
    server_env_keys: tuple[str, ...],
) -> list[str]:
    """The module-form proxy argv the native relay parses."""

    argv = [*MODULE_PREFIX, proxy, f"--guard-home={guard_home}"]
    for flag, value in (
        ("--home", getattr(args, "home", None)),
        ("--workspace", getattr(args, "workspace", None)),
        ("--server-name", getattr(args, "server_name", None)),
        ("--server-id", server_id),
        ("--source-scope", getattr(args, "source_scope", None)),
        ("--config-path", getattr(args, "config_path", None)),
        ("--transport", getattr(args, "transport", None)),
        ("--command", server_command),
    ):
        if value:
            argv.append(f"{flag}={value}")
    argv.extend(f"--arg={value}" for value in server_args)
    argv.extend(f"--server-env-key={key}" for key in server_env_keys)
    return argv


def _previous_stable_relay_executable(guard_home: Path) -> Path | None:
    """Validate the selected previous wheel before launch, not an unqualified old v1 relay."""
    from ..native_runtime import _manifest_for_bundled_identity, native_runtime_status

    status = native_runtime_status()
    identity, caps = status.identity, status.capabilities
    if status.mode != "force" or not status.available or not status.compatible or identity is None or caps is None:
        return None
    if caps.runtime_version != _PREVIOUS_STABLE_VERSION or _LEGACY_RELAY_FEATURE not in caps.features:
        return None
    # The old runtime must carry its matching release manifest. Merely claiming
    # the legacy capability or a version/build is not the previous-wheel proof.
    manifest, _ = _manifest_for_bundled_identity(identity, expected_package_version=_PREVIOUS_STABLE_VERSION)
    if (
        manifest is None
        or manifest.source_sha != _PREVIOUS_STABLE_SOURCE
        or caps.build_sha != manifest.source_sha
        or caps.rule_digest != manifest.rule_digest
        or caps.protocol_version != manifest.protocol_version
        or _PREVIOUS_STABLE_TARGETS.get(manifest.target) != (caps.target, manifest.platform_tag)
    ):
        return None
    # The built-in command-control v1 marker is bound to the resident's
    # compiled program. A different catalog (even signed, same-protocol)
    # cannot acknowledge the current policy snapshot. Never downgrade the
    # installed authority to the previous wheel's program to make it bind.
    from ..native_command_control_binding import load_native_command_program_metadata
    from ..native_policy_snapshot_constants import NativePolicySnapshotError

    try:
        metadata = load_native_command_program_metadata()
    except NativePolicySnapshotError as error:
        raise _PreviousRelayProgramMismatchError from error
    if (caps.program_digest, caps.catalog_digest, caps.trust_digest) != (
        metadata.program_digest,
        metadata.catalog_digest,
        metadata.trust_digest,
    ):
        raise _PreviousRelayProgramMismatchError
    if not getattr(sys, "frozen", False):
        return identity.path
    from ..native_runtime_durable import durable_hook_runtime

    return durable_hook_runtime(identity, guard_home)


def run_relay(argv: list[str], *, guard_home: Path) -> int:
    """Replace this process with the native relay, or refuse with the repair."""

    runtime = native_hook_bridge_executable(RELAY_FEATURE, guard_home=guard_home)
    if runtime is None:
        try:
            runtime = _previous_stable_relay_executable(guard_home)
        except _PreviousRelayProgramMismatchError:
            print(_PROGRAM_MISMATCH, file=sys.stderr)
            return 1
    elif forced_runtime_passed_over():
        runtime = None
    if runtime is None:
        print(UNAVAILABLE, file=sys.stderr)
        return 1
    launch = [str(runtime), RELAY_COMMAND, sys.executable, *argv]
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        if os.name == "nt":
            return subprocess.call(launch)
        os.execv(launch[0], launch)
    except OSError:
        # The runtime found a moment ago is gone or cannot run.
        print(UNAVAILABLE, file=sys.stderr)
    return 1


def relay_proxy_command(proxy: str, args: argparse.Namespace, *, guard_home: Path) -> int:
    """Run a ``*-mcp-proxy`` command whose server is on its own argv."""

    argv = relay_argv(
        proxy,
        args,
        guard_home=guard_home,
        server_command=args.server_command,
        server_args=list(args.server_args),
        server_id=getattr(args, "server_id", None),
        server_env_keys=tuple(args.server_env_keys),
    )
    return run_relay(argv, guard_home=guard_home)


__all__ = ["relay_argv", "relay_proxy_command", "run_relay"]
