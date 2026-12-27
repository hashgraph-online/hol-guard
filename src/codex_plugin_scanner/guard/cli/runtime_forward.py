"""Commands the native runtime owns end to end.

The runtime reads the arguments and writes the answer; Python only resolves
the Guard home, sets up the resident's key for it and hands everything over.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TextIO

FEATURE = "native-context-cli-v1"
_SCHEMA = "guard-context-assistance-cli.v1"
_RUNTIME_UNAVAILABLE = "native_runtime_unavailable"
_HOME_UNAVAILABLE = "native_context_assistance_home_unavailable"
_MESSAGES = {
    _RUNTIME_UNAVAILABLE: "Guard's native runtime is unavailable on this machine. Guard protection remains available.",
    _HOME_UNAVAILABLE: "The local Guard context service could not be reached. Check this installation's Guard home.",
}


def _refuse(message: str) -> int:
    print(message, file=sys.stderr)
    return 2


def run_stored_command(argv: Sequence[str], *, retained_entry: bool = False) -> int:
    """Borrow the verified executable and pass the original argv and stdin once."""
    started = time.monotonic_ns()
    missing = "Guard could not load the native launcher. Run `hol-guard repair`."
    try:
        from ..hook_review.hook_fail_closed import CLI_FAILURE_DELIVERY
        from ..native_runtime import runtime_for_call

        missing = CLI_FAILURE_DELIVERY["runtime_missing"]
        plan = CLI_FAILURE_DELIVERY["stored_commands"][argv[0]]
        if retained_entry and argv[0] != "__guard-bounded-hook":
            return _refuse(missing)
        for argument in argv:
            argument.encode("utf-8")
        config = json.loads(argv[1])
        if not isinstance(config, dict):
            return _refuse(missing)
        timeout = config.get(plan["timeout"])
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            return _refuse(missing)
        if not math.isfinite(timeout) or timeout <= 0:
            return _refuse(missing)

        feature = "bounded-hook-bridge-v1" if retained_entry else plan["feature"]
        selection = runtime_for_call(feature, deadline_monotonic=started / 1e9 + timeout)
        if selection is None:
            return _refuse(missing)
        identity, features = selection
        if retained_entry and plan["feature"] not in features:
            # The 3.62 source launcher carried a positional config, without an
            # elapsed-time flag. Do not select another runtime or translate a
            # newer OpenCode wire; only its own advertised positional bridge.
            if getattr(sys, "frozen", False) or (
                len(argv) != 2 and tuple(argv[2:]) != ("#", "HOL_GUARD_MANAGED_ZCODE")
            ):
                return _refuse(missing)
            if config.get("harness") == "muse" and "bounded-hook-bridge-muse-v1" not in features:
                return _refuse(missing)
            return _forward(
                identity.path,
                plan["command"],
                None,
                argv[1:],
                timeout,
                plan["grace_ms"],
                started,
                missing,
                positional_config=config,
            )
        for candidate in plan["frozen" if getattr(sys, "frozen", False) else "source"]:
            if candidate[0] is None or candidate[0] in features:
                _, flag, absolute = candidate
                break
        else:
            return _refuse(missing)
        if absolute is not None:
            path = config.get(absolute)
            if not isinstance(path, str) or "\0" in path or not Path(path).is_absolute():
                return _refuse(missing)

        return _forward(identity.path, plan["command"], flag, argv[1:], timeout, plan["grace_ms"], started, missing)
    except (
        ImportError,
        LookupError,
        OSError,
        OverflowError,
        RuntimeError,
        TypeError,
        ValueError,
        subprocess.SubprocessError,
    ):
        return _refuse(missing)


def forward_native(
    argv: Sequence[str],
    feature: str,
    command: str,
    flag: str,
    timeout: float,
    *,
    retained_entry: bool = False,
) -> int:
    """Forward inherited streams to a verified, synchronous native command."""
    started = time.monotonic_ns()
    missing = "Guard could not load the native launcher. Run `hol-guard repair`."
    try:
        from ..native_runtime import runtime_for_call

        if retained_entry:
            from ..hook_review.hook_fail_closed import CLI_FAILURE_DELIVERY

            missing = CLI_FAILURE_DELIVERY["runtime_missing"]
        selection = runtime_for_call(feature, deadline_monotonic=started / 1e9 + timeout)
        if selection is None:
            return _refuse(missing)
        return _forward(selection[0].path, command, flag, argv, timeout, 2000, started, missing)
    except (
        ImportError,
        LookupError,
        OSError,
        OverflowError,
        RuntimeError,
        TypeError,
        ValueError,
        subprocess.SubprocessError,
    ):
        return _refuse(missing)


class _MissingHomeError(ValueError):
    """`--guard-home` was given without a folder."""


class _ForwardFlag(argparse.Action):
    """Keep a value flag, in order, for the runtime to read.

    A command with no subcommand starts with its flags, and argparse never
    hands a leading flag to a trailing remainder, so each one is named here.
    """

    def __call__(self, parser, namespace, values, option_string=None) -> None:  # type: ignore[override]
        kept = list(getattr(namespace, self.dest, None) or [])
        kept += [str(option_string), str(values)]
        setattr(namespace, self.dest, kept)


class _ForwardSwitch(_ForwardFlag):
    """Keep a flag that takes no value, in order, for the runtime to read."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs["nargs"] = 0
        super().__init__(*args, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None) -> None:  # type: ignore[override]
        setattr(namespace, self.dest, [*(getattr(namespace, self.dest, None) or []), str(option_string)])


def configure_forward(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    name: str,
    help_text: str,
    aliases: tuple[str, ...] = (),
    *,
    needs_resident: bool = True,
    value_flags: tuple[str, ...] = (),
    switch_flags: tuple[str, ...] = (),
    schema: str = _SCHEMA,
) -> None:
    parser = subparsers.add_parser(name, help=help_text, add_help=False, aliases=list(aliases))
    parser.set_defaults(
        forward_command=name,
        forward_needs_resident=needs_resident,
        forward_flags=None,
        forward_schema=schema,
    )
    parser.add_argument("--guard-home")
    parser.add_argument("--json", action="store_true")
    for flag in value_flags:
        parser.add_argument(flag, dest="forward_flags", action=_ForwardFlag)
    for flag in switch_flags:
        parser.add_argument(flag, dest="forward_flags", action=_ForwardSwitch)
    parser.add_argument("-h", "--help", dest="forward_help", action="store_true")
    parser.add_argument("forward_args", nargs=argparse.REMAINDER)


def _guard_home_argument(forwarded: list[str], default: str | None) -> tuple[list[str], str | None]:
    """Take `--guard-home` out of the forwarded arguments; the last one wins."""
    rest: list[str] = []
    home = default
    items = iter(forwarded)
    for item in items:
        if item == "--guard-home":
            home = next(items, None)
            if home is None or home.startswith("-"):
                raise _MissingHomeError(item)
        elif item.startswith("--guard-home="):
            home = item.split("=", 1)[1]
            if not home:
                raise _MissingHomeError(item)
        else:
            rest.append(item)
    return rest, home


_ENVELOPE_FLAGS = frozenset({"--strict", "--check"})


def _envelope_tail(forward_command: str, forwarded: list[str]) -> tuple[list[str], list[str]]:
    """Split `sandbox envelope` arguments at the harness command.

    Every envelope option takes a value apart from the `--strict` and
    `--check` flags, and the command starts after `--` or at the first word
    that is no option, as the runtime reads it. The command
    and its arguments are forwarded unchanged: its own `--help`, `--json` or
    `--guard-home` is never read as Guard's.
    """
    if forward_command != "sandbox" or forwarded[:1] != ["envelope"]:
        return forwarded, []
    at = 1
    while at < len(forwarded):
        item = forwarded[at]
        if item == "--" or not item.startswith("-"):
            break
        at += 1 if "=" in item or item in _ENVELOPE_FLAGS else 2
    return forwarded[:at], forwarded[at:]


def _forward(
    path: Path,
    command: str,
    flag: str | None,
    argv: Sequence[str],
    timeout: float,
    grace_ms: int,
    started: int,
    missing: str,
    *,
    positional_config: dict[str, object] | None = None,
) -> int:
    sys.stdout.flush()
    elapsed = time.monotonic_ns() - started
    remaining = timeout - elapsed / 1e9
    if remaining <= 0:
        return _refuse(missing)
    if positional_config is not None:
        if flag is not None:
            return _refuse(missing)
        # Historical 3.62 positional wire charged the time spent selecting
        # the runtime in timeout_seconds, before passing inherited stdin once.
        budgeted = json.dumps(
            {**positional_config, "timeout_seconds": remaining}, ensure_ascii=True, separators=(",", ":")
        )
        arguments = [budgeted, *argv[1:]]
    elif flag is not None:
        arguments = [flag, str(elapsed), *argv]
    else:
        return _refuse(missing)
    return subprocess.run(
        [str(path), command, *arguments], timeout=remaining + grace_ms / 1000, check=False
    ).returncode


def _read_only_home(raw_home: str | None) -> Path:
    """The home a command that only reads would use, found without moving it.

    `resolve_guard_home` may move a legacy home into the canonical one. A
    read-only command must not change Guard state, so it reads the canonical
    home when it holds anything and otherwise a legacy home in place. An empty
    directory is not a home, the same as for the resolver.
    """
    from ..config import DEFAULT_GUARD_DIRNAME, LEGACY_GUARD_DIRNAMES

    if raw_home:
        return Path(raw_home).expanduser().resolve()
    user_home = Path.home()
    canonical = user_home / DEFAULT_GUARD_DIRNAME
    for candidate in (canonical, *(user_home / relative for relative in LEGACY_GUARD_DIRNAMES)):
        if _holds_anything(candidate):
            return candidate
    return canonical


def _holds_anything(directory: Path) -> bool:
    """Whether ``directory`` holds an entry. Only an absent home is empty.

    A home that exists but cannot be listed raises, so the caller reports it as
    unavailable instead of reading a legacy store in its place.
    """
    try:
        with os.scandir(directory) as entries:
            return any(True for _ in entries)
    except (FileNotFoundError, NotADirectoryError):
        return False


def _names_store(forwarded: list[str]) -> bool:
    return any(item == "--db" or item.startswith("--db=") for item in forwarded)


def _asks_for_help(forwarded: list[str]) -> bool:
    """Whether the runtime would answer with usage: a help flag that is no option's value."""
    values = {"--job-id", "--generation", "--limit"}
    return any(
        item in ("-h", "--help") and (at == 0 or forwarded[at - 1] not in values) for at, item in enumerate(forwarded)
    )


def _fail(code: str, as_json: bool, output: TextIO, schema: str = _SCHEMA) -> int:
    if as_json:
        print(json.dumps({"schema": schema, "status": "unavailable", "code": code}), file=output)
    else:
        print(_MESSAGES[code], file=output)
    return 1


def run_forward(args: argparse.Namespace, *, output_stream: TextIO | None = None, **_: Any) -> int:
    from ..config import resolve_guard_home
    from ..native_context import ensure_resident_prerequisite
    from ..native_recovery_store import recovery_runtime_path

    output = output_stream if output_stream is not None else sys.stdout
    schema = getattr(args, "forward_schema", _SCHEMA)
    needs_resident = getattr(args, "forward_needs_resident", True)
    forward_args = [*(getattr(args, "forward_flags", None) or []), *args.forward_args]
    forward_args, command_tail = _envelope_tail(args.forward_command, forward_args)
    as_json = bool(args.json) or "--json" in forward_args
    try:
        forwarded, raw_home = _guard_home_argument(forward_args, args.guard_home)
    except _MissingHomeError:
        print(f"hol-guard {args.forward_command}: --guard-home needs a folder", file=sys.stderr)
        return 2
    argv = [*forwarded, *command_tail]
    if args.json:
        argv.insert(0, "--json")
    if args.forward_help:
        argv.insert(0, "--help")
    elif needs_resident and _asks_for_help(forwarded):
        pass  # `context status --help` prints usage, so it must not prepare the home.
    elif not needs_resident and raw_home is None and _names_store(forwarded):
        pass  # The command reads the named store and needs no home.
    else:
        try:
            home = Path(resolve_guard_home(raw_home)) if needs_resident else _read_only_home(raw_home)
        except (OSError, RuntimeError, ValueError):
            return _fail(_HOME_UNAVAILABLE, as_json, output, schema)
        # The resident refuses every request until the home's verifier key
        # exists, and never creates it itself.
        if needs_resident and not ensure_resident_prerequisite(home):
            return _fail(_HOME_UNAVAILABLE, as_json, output, schema)
        argv[:0] = ["--guard-home", str(home)]
    # `sandbox envelope` runs a harness session, whose output goes straight
    # to the terminal.
    passthrough = args.forward_command == "sandbox" and forwarded[:1] == ["envelope"]
    try:
        runtime = recovery_runtime_path(FEATURE)
        if passthrough:
            return _wait_through_interrupts(subprocess.Popen([runtime, args.forward_command, *argv]))
        completed = subprocess.run(
            [runtime, args.forward_command, *argv],
            stdout=None if passthrough else subprocess.PIPE,
            check=False,
        )
    except (OSError, RuntimeError):
        return _fail(_RUNTIME_UNAVAILABLE, as_json, output, schema)
    if completed.stdout is not None:
        output.write(completed.stdout.decode("utf-8", errors="replace"))
    return completed.returncode


def _wait_through_interrupts(process: subprocess.Popen[bytes]) -> int:
    """Wait for a session the runtime runs to end on its own.

    Ctrl-C reaches the runtime too, and it stops the harness and runs the
    session's final sync before it exits. Killing it here would cut that sync
    short, so an interrupt only resumes the wait.
    """
    while True:
        try:
            return process.wait()
        except KeyboardInterrupt:
            continue
