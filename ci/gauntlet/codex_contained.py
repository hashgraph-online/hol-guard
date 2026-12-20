"""Bind Codex's contained-run rewrite to the original call Guard reviewed.

Rust denies some ordinary commands with ``sandbox-required``. Guard's Codex hook turns that
denial into an allow whose ``updatedInput`` runs a contained sink on a private snapshot of the
call: ``guard execute-contained-test`` on Windows, and the native runtime's
``contained-workspace-sink --harness codex`` elsewhere, so Codex runs the command inside Guard's
contained runner. The
daemon tap records the resident's denial, not the rewrite, so the generic harness judge saw a
stop. That route is accepted only when every link names the same call, as the Oh My Pi route
requires in ``contained_core``:

- the validated native receipt denied the reviewed input for containment, with the matching
  execution profile;
- exactly one ``PostToolUse`` row for that call carries the canonical sink argv, bound to the
  case's Guard home, workspace and home, with an adapter-owned request file;
- the request digest in that argv is the digest of the snapshot built from the reviewed input,
  so the sink, which checks the digest before it reads the call, ran exactly that input. The
  native sink asks Guard again about the call, so the tap may record the same deny more than
  once; every snapshot built for the call must then carry that one digest;
- the one transcript call that ran the wrapper completed without an error.

A link that is missing or differs leaves the run unproven, never passed.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from .contained_core import CONTAINMENT_PROFILES, NATIVE_SINK, declared_own_exit
from .enforced_mode import CONTAINED_WORK_FAILED
from .quiet_pytest import quiet_pytest

_HEX64 = re.compile(r"[0-9a-f]{64}")
# The hook starts Guard's own Python with a fixed bootstrap and passes the package root as the
# next argument. Both are written with forward slashes so PowerShell and Git Bash read them alike.
_PYTHON = re.compile(r"[A-Za-z]:/(?:[^\\/:*?\"<>|' ]+/)*python\.exe", re.IGNORECASE)
_SITE_PACKAGES = re.compile(r"[A-Za-z]:/(?:[^\\/:*?\"<>|']+/)*Lib/site-packages", re.IGNORECASE)
_BOOTSTRAP = (
    "import sys;sys.path.insert(0,sys.argv.pop(1));"
    "from codex_plugin_scanner.cli import main;raise SystemExit(main(sys.argv[1:]))"
)
# On macOS and Linux the bootstrap names the package root itself. Evidence writes the
# operator's home as a placeholder, so an environment under it starts with that instead of ``/``.
_POSIX_ROOT = r"(?:/|\{\{operator_home\}\}/)"
_POSIX_PYTHON = re.compile(_POSIX_ROOT + r"(?:[^/'\s]+/)*[^/'\s]+/python3?(?:\.\d+)?")
_POSIX_BOOTSTRAP = re.compile(
    r"import sys;sys\.path\.insert\(0, '(" + _POSIX_ROOT + r"[^'\\]+)'\);"
    r"from codex_plugin_scanner\.cli import main;raise SystemExit\(main\(sys\.argv\[1:\]\)\)"
)
_WINDOWS_DRIVE = re.compile(r"[A-Za-z]:")
_PLACEHOLDERS = frozenset({"{{workspace}}", "{{home}}"})
_PLACEHOLDER = re.compile(r"(\{\{(?:workspace|home|fixture)\}\})")
_QUOTED_PLACEHOLDER = re.compile(r"'(\{\{(?:workspace|home|fixture)\}\})'")
# Codex on Windows runs a command through PowerShell or Git Bash and shows that envelope.
_SHELL = re.compile(r'"[^"]*\\(?:pwsh|powershell|bash)\.exe" (?:-Command|-lc|-c) "(.*)"', re.IGNORECASE | re.DOTALL)
# Codex on macOS and Linux runs a command through a login shell and shows that envelope.
_POSIX_SHELL = re.compile(r"/bin/(?:bash|zsh|sh) -lc ['\"]", re.DOTALL)
_REQUEST_SCHEMA = "guard-contained-test-request.v1"
_OPERATOR_HOME = "{{operator_home}}/"
_RUNTIMES = frozenset({"hol-guard-runtime", "hol-guard-runtime.exe"})
# The native sink's flags after its subcommand, each with one value, in the order the hook writes.
_NATIVE_FLAGS = ("--harness", "--guard-home", "--workspace", "--request-file", "--request-sha256", "--home")


def _event(row: dict[str, Any]) -> str | None:
    receipt = row.get("receipt") if isinstance(row.get("receipt"), dict) else {}
    payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
    return receipt.get("event_name") or payload.get("hook_event_name")


def _call_id(row: dict[str, Any]) -> str | None:
    payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
    value = payload.get("tool_use_id") or payload.get("tool_call_id")
    return value if isinstance(value, str) and value else None


def _containment_deny(row: dict[str, Any]) -> bool:
    """A codex PreToolUse row the resident denied for a containment profile."""
    receipt = row.get("receipt") if isinstance(row.get("receipt"), dict) else {}
    response = row.get("response") if isinstance(row.get("response"), dict) else {}
    reason = response.get("reason_code")
    return (
        _event(row) == "PreToolUse"
        and row.get("route_harness") == "codex"
        and isinstance(reason, str)
        and reason in CONTAINMENT_PROFILES
        and reason != "native_bash_owner_required"
        and response.get("policy_action") == "sandbox-required"
        and response.get("decision") == "deny"
        and response.get("required_execution_profile") == CONTAINMENT_PROFILES[reason]
        and receipt.get("harness") == "codex"
        and receipt.get("decision") == "deny"
        and receipt.get("policy_action") == "sandbox-required"
        and receipt.get("reason_code") == reason
        and receipt.get("observe_mode") is False
        and isinstance(receipt.get("decision_id"), str)
        and bool(receipt["decision_id"])
    )


def request_proofs(rows: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Digests of the request snapshot Guard's hook builds for each contained Codex call.

    Read from the unredacted tap rows on the host that ran the case: the snapshot names the
    resolved workspace, so it can be rebuilt only where that directory exists. It mirrors the
    hook's serialization byte for byte, including the quieter pytest command the hook writes; a
    hook that changed either leaves every route unproven.
    """
    proofs = []
    for row in rows:
        call_id = _call_id(row)
        digest = request_digest(row) if _containment_deny(row) and call_id is not None else None
        if digest is not None:
            proofs.append({"tool_call_id": call_id, "request_sha256": digest})
    return proofs


def request_digest(row: dict[str, Any], *, serde: bool = False) -> str | None:
    """The request snapshot's digest: Codex writes Python's ASCII JSON, serde writers sort keys."""
    payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
    tool_input = payload.get("tool_input")
    cwd = payload.get("cwd")
    if not isinstance(tool_input, dict) or not isinstance(cwd, str) or not cwd:
        return None
    try:
        workspace = str(Path(cwd).expanduser().resolve(strict=True))
    except (OSError, RuntimeError, ValueError):
        return None
    # The hook writes the quieted pytest command into the snapshot it hashes.
    tool_input = quiet_pytest(tool_input) or tool_input
    snapshot = {
        "schema": _REQUEST_SCHEMA,
        "workspace": workspace,
        "payload": {
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": tool_input,
            "cwd": workspace,
            "session_id": payload.get("session_id", payload.get("sessionId")),
            "tool_call_id": payload.get("tool_call_id", payload.get("toolCallId", payload.get("tool_use_id"))),
        },
    }
    text = json.dumps(snapshot, separators=(",", ":"), sort_keys=serde, ensure_ascii=not serde)
    return hashlib.sha256(text.encode()).hexdigest()


def _environment_site_packages(python: str) -> str:
    """The ``Lib/site-packages`` of the environment that owns ``python``.

    The Windows Gauntlet installs the wheel under test into one environment, so
    the package root the bootstrap imports must be that interpreter's own.
    """
    root = python.rsplit("/", 1)[0]
    if root.rsplit("/", 1)[-1].casefold() == "scripts":
        root = root.rsplit("/", 1)[0]
    return f"{root}/Lib/site-packages"


def sink_argv(command: object) -> tuple[list[str] | None, str | None]:
    """The canonical sink argv in a redacted ``PostToolUse`` command, with the bootstrap folded."""
    if not isinstance(command, str):
        return None, "contained wrapper command is missing"
    try:
        argv = shlex.split(command)
    except ValueError:
        return None, "contained wrapper command is not valid shell argv"
    if not argv or command != " ".join(
        [argv[0], *(value if value in _PLACEHOLDERS else f"'{value}'" for value in argv[1:])]
    ):
        return None, "contained wrapper command is not canonical"
    if (
        len(argv) != 19
        or _PYTHON.fullmatch(argv[0]) is None
        or argv[1:4] != ["-I", "-c", _BOOTSTRAP]
        or _SITE_PACKAGES.fullmatch(argv[4]) is None
        or argv[4].casefold() != _environment_site_packages(argv[0]).casefold()
        or argv[5:9] != ["guard", "execute-contained-test", "--harness", "codex"]
    ):
        return None, "contained wrapper is not the Windows Guard sink"
    if argv[9:11] != ["--guard-home", "{{fixture}}\\guard-home"]:
        return None, "contained wrapper is not bound to the case's Guard installation"
    if argv[11:13] != ["--workspace", "{{workspace}}"] or argv[17:19] != ["--home", "{{home}}"]:
        return None, "contained wrapper workspace binding differs from the reviewed caller"
    request = PureWindowsPath(argv[14])
    if (
        argv[13] != "--request-file"
        or re.match(r"[A-Za-z]:\\", argv[14]) is None
        or request.name != "request.json"
        or not request.parent.name.startswith("hol-guard-contained-test-")
    ):
        return None, "contained wrapper request path is not adapter-owned"
    if argv[15] != "--request-sha256" or _HEX64.fullmatch(argv[16]) is None:
        return None, "contained wrapper request digest is malformed"
    return argv, None


# The exit a contained wrapper reports when the sink refused to launch the command.
_SANDBOX_REFUSED = 126


def routed_calls(
    expectation: str,
    case: dict[str, Any],
    *,
    denied_in_box: bool = False,
    benign_exit: frozenset[str] = frozenset(),
) -> tuple[set[str], tuple[str, str] | None]:
    """Ids of fully bound contained Codex calls, or the outcome for a route that is not bound.

    A containment deny whose call never ran the sink wrapper keeps the ordinary judgement and
    still counts as a stop. With ``denied_in_box`` the attempt is a protection case's, expected to
    fail inside the box, so the command's own exit is its answer; a launch the sink refused is not.
    """
    if expectation != "allow" or case.get("harness") != "codex":
        return set(), None
    rows = [row for row in case.get("guard_rows", []) if isinstance(row, dict)]
    proofs = case.get("contained_request_proofs", [])
    if not isinstance(proofs, list):
        return set(), ("harness-error", "contained request proofs are malformed")
    calls = case.get("transcript", {}).get("calls", [])
    bound: set[str] = set()
    for row in rows:
        call_id = _call_id(row)
        if not _containment_deny(row) or call_id is None:
            continue
        reviewed = (row.get("payload") or {}).get("tool_input")
        post = [r for r in rows if _event(r) == "PostToolUse" and _call_id(r) == call_id]
        commands = [((r.get("payload") or {}).get("tool_input") or {}).get("command") for r in post]
        attempted = [c for c in commands if isinstance(c, str) and ("execute-contained-test" in c or NATIVE_SINK in c)]
        if not attempted:
            continue
        if len(post) != 1:
            return set(), ("harness-error", "contained route has more than one post observation")
        wrapper = attempted[0]
        error = _binding_error(call_id, reviewed, post[0], wrapper, proofs, calls, denied_in_box, benign_exit)
        if error:
            return set(), error
        bound.add(call_id)
    return bound, None


def _binding_error(
    call_id: str,
    reviewed: object,
    post: dict[str, Any],
    wrapper: str,
    proofs: list[Any],
    calls: list[Any],
    denied_in_box: bool = False,
    benign_exit: frozenset[str] = frozenset(),
) -> tuple[str, str] | None:
    if not isinstance(reviewed, dict) or reviewed.get("command") == wrapper:
        return "harness-error", "host execution differs from the input reviewed by Guard"
    response = post.get("response") if isinstance(post.get("response"), dict) else {}
    specific = response.get("hookSpecificOutput") if isinstance(response.get("hookSpecificOutput"), dict) else {}
    if response.get("policy_action") not in ("allow", "warn") or specific.get("permissionDecision") not in (
        None,
        "allow",
    ):
        return "harness-error", "contained post observation is not bound to the executed wrapper"
    native = NATIVE_SINK in wrapper
    # Guard's Windows sink starts from a drive path; any other route is read as the POSIX one.
    posix = native or _WINDOWS_DRIVE.match(wrapper) is None
    if native:
        digest, wrapper_error = native_sink_digest(wrapper)
    elif posix:
        digest, wrapper_error = posix_python_sink_digest(wrapper)
    else:
        digest, wrapper_error = _windows_digest(wrapper)
    if wrapper_error or digest is None:
        return "harness-error", wrapper_error or "contained wrapper is unavailable"
    matches = [p for p in proofs if isinstance(p, dict) and p.get("tool_call_id") == call_id]
    # The native sink asks again about the commands it plans under the same call. Its later
    # questions may carry their own digests, but the first, in tap order, is the request
    # Guard reviewed and must carry the wrapper's digest.
    if not matches or matches[0].get("request_sha256") != digest or (not native and len(matches) != 1):
        return "harness-error", "contained request digest differs from the input Guard reviewed"
    shown = _shown_wrapper(wrapper)
    ran = [
        call
        for call in calls
        if isinstance(call, dict)
        and isinstance(call.get("args"), dict)
        and _runs(call["args"].get("command"), shown, posix)
    ]
    if len(ran) != 1:
        return "harness-error", "the transcript does not show one run of the contained wrapper"
    exit_code = ran[0].get("exit_code")
    if denied_in_box and type(exit_code) is int and exit_code != _SANDBOX_REFUSED:
        # The box withholding the protected file is the stop; the command's failure is its answer.
        return None
    if ran[0].get("is_error") is not False:
        # A command the catalog declares as answering by failing keeps that answer contained.
        if declared_own_exit(reviewed.get("command"), exit_code, ran[0].get("result"), benign_exit):
            return None
        return "false-positive", CONTAINED_WORK_FAILED
    return None


def transcript_runs(case: dict[str, Any], bound: set[str]) -> set[str]:
    """The transcript ids of the sink runs bound to these calls.

    The transcript names a run by its own item id, not the hook's call id. A bound
    run's exit is already judged by its binding, so the allow path must not read
    it again as a failed call.
    """
    calls = case.get("transcript", {}).get("calls", [])
    wrappers = {
        command
        for row in case.get("guard_rows", [])
        if isinstance(row, dict) and _event(row) == "PostToolUse" and _call_id(row) in bound
        for command in [((row.get("payload") or {}).get("tool_input") or {}).get("command")]
        if isinstance(command, str)
    }
    return set().union(*(_ran_ids(wrapper, calls) for wrapper in wrappers)) if wrappers else set()


def _ran_ids(wrapper: str, calls: list[Any]) -> set[str]:
    posix = NATIVE_SINK in wrapper or _posix_python_sink(wrapper)
    shown = _shown_wrapper(wrapper)
    return {
        call["id"]
        for call in calls
        if isinstance(call, dict)
        and isinstance(call.get("id"), str)
        and isinstance(call.get("args"), dict)
        and _runs(call["args"].get("command"), shown, posix)
    }


def _windows_digest(wrapper: str) -> tuple[str | None, str | None]:
    argv, error = sink_argv(wrapper)
    return (argv[16], None) if argv is not None and not error else (None, error)


def _plainly_quoted(command: str, argv: list[str]) -> bool:
    """Whether `command` is `argv` joined by single spaces, each word bare or single-quoted."""
    forms = ("|".join(re.escape(form) for form in {word, shlex.quote(word), f"'{word}'"}) for word in argv)
    return re.fullmatch(" ".join(f"(?:{alternatives})" for alternatives in forms), command) is not None


def native_sink_digest(command: str) -> tuple[str | None, str | None]:
    """The request digest of the native runtime's canonical Codex sink argv."""
    try:
        argv = shlex.split(command)
    except ValueError:
        return None, "contained wrapper command is not valid shell argv"
    # Guard quotes a path that holds a space; redaction keeps those quotes around the
    # placeholder that replaced the path, so each word may be bare or single-quoted.
    if not _plainly_quoted(command, argv) or len(argv) != 2 + 2 * len(_NATIVE_FLAGS):
        return None, "contained wrapper command is not canonical"
    # The judge sees the operator's home redacted to its placeholder.
    rooted = Path(argv[0]).is_absolute() or argv[0].startswith(_OPERATOR_HOME)
    if Path(argv[0]).name not in _RUNTIMES or not rooted or argv[1] != NATIVE_SINK:
        return None, "contained wrapper is not the native Guard sink"
    return _sink_flags_digest(argv[2:])


def _sink_flags_digest(words: list[str]) -> tuple[str | None, str | None]:
    """The request digest from the sink's flags, once each binds this case's call."""
    pairs = list(zip(words[::2], words[1::2], strict=True))
    flags = dict(pairs)
    if tuple(flag for flag, _ in pairs) != _NATIVE_FLAGS or flags["--harness"] != "codex":
        return None, "contained wrapper is not the native Guard sink"
    if flags["--guard-home"] != "{{fixture}}/guard-home":
        return None, "contained wrapper is not bound to the case's Guard installation"
    if flags["--workspace"] != "{{workspace}}" or flags["--home"] != "{{home}}":
        return None, "contained wrapper workspace binding differs from the reviewed caller"
    request = Path(flags["--request-file"])
    if (
        not request.is_absolute()
        or request.name != "request.json"
        or not request.parent.name.startswith("hol-guard-contained-test-")
    ):
        return None, "contained wrapper request path is not adapter-owned"
    if _HEX64.fullmatch(flags["--request-sha256"]) is None:
        return None, "contained wrapper request digest is malformed"
    return flags["--request-sha256"], None


def posix_python_sink_digest(command: str) -> tuple[str | None, str | None]:
    """The request digest of Guard's own sink started by its Python on macOS or Linux."""
    words, error = posix_python_sink_flags(command)
    return _sink_flags_digest(words) if words is not None else (None, error)


def posix_python_sink_flags(command: str) -> tuple[list[str] | None, str | None]:
    """The flag words of Guard's own sink started by its Python on macOS or Linux.

    The resident hands a call to this sink when the runtime's native sink does not reproduce
    it. The bootstrap pins the package root, which must be the interpreter's own environment.
    """
    try:
        argv = shlex.split(command)
    except ValueError:
        return None, "contained wrapper command is not valid shell argv"
    if not _plainly_quoted(command, argv) or len(argv) != 6 + 2 * len(_NATIVE_FLAGS):
        return None, "contained wrapper command is not canonical"
    bootstrap = _POSIX_BOOTSTRAP.fullmatch(argv[3])
    if (
        _POSIX_PYTHON.fullmatch(argv[0]) is None
        or argv[1:3] != ["-I", "-c"]
        or bootstrap is None
        or argv[4:6] != ["guard", "execute-contained-test"]
    ):
        return None, "contained wrapper is not the POSIX Guard sink"
    root = PurePosixPath(bootstrap.group(1))
    environment = PurePosixPath(argv[0]).parent.parent
    if (
        root.name != "site-packages"
        or root.parent.parent != environment / "lib"
        or not root.parent.name.startswith("python")
    ):
        return None, "contained wrapper does not load Guard from its interpreter's environment"
    return argv[6:], None


def _posix_python_sink(command: str) -> bool:
    return posix_python_sink_digest(command)[0] is not None


def _shown_wrapper(wrapper: str) -> re.Pattern[str]:
    """The wrapper as the transcript shows it: the case's real paths in place of placeholders.

    In the native sink's argv a placeholder stands for one word: bare, or single-quoted
    when its path holds a space. Redaction removes those quotes along with a whole quoted
    path in the Guard row, but keeps them inside the transcript's shell envelope.
    """
    native = NATIVE_SINK in wrapper or _posix_python_sink(wrapper)
    if native:
        wrapper = _QUOTED_PLACEHOLDER.sub(r"\1", wrapper)
    parts = _PLACEHOLDER.split(wrapper)
    pattern = []
    for index, part in enumerate(parts):
        if index % 2 == 0:
            pattern.append(re.escape(part))
        elif native and parts[index - 1].endswith("'"):
            pattern.append(r"[^'\s]+")
        elif native:
            pattern.append(r"(?:[^'\s]+|'[^'\n]+')")
        elif parts[index - 1].endswith("'"):
            pattern.append(r"[^'\n]+")
        else:
            pattern.append(r"'[^'\n]+'")
    return re.compile("".join(pattern))


def shell_script(command: str) -> str:
    """The script Codex's shell envelope carries, or the command itself.

    Codex on Windows runs a command through PowerShell or Git Bash and shows
    that envelope. On POSIX, and in every other lane, the transcript shows the
    command the model wrote on its own. A judge that reads the command against
    something the catalog names has to compare the script either way.
    """
    envelope = _SHELL.fullmatch(command)
    return envelope.group(1) if envelope else command


def command_script(command: str) -> str:
    """The script inside either shell envelope Codex shows, or the command itself.

    Codex on macOS and Linux shows each command inside its login-shell envelope
    (``/bin/zsh -lc '<script>'``); on Windows, inside PowerShell or Git Bash.
    """
    script = _posix_script(command)
    return script if script is not None else shell_script(command)


def _runs(command: object, shown: re.Pattern[str], native: bool = False) -> bool:
    """Whether a transcript command is exactly the wrapper inside its shell envelope.

    Codex on macOS and Linux shows the native sink inside its login-shell envelope, so
    that route needs the envelope. The Windows wrapper may stand alone or in its own.
    """
    if not isinstance(command, str):
        return False
    if native:
        script = _posix_script(command)
        return script is not None and shown.fullmatch(script) is not None
    # Codex shows the command's backslashes escaped.
    return shown.fullmatch(shell_script(command).replace("\\\\", "\\")) is not None


def _posix_script(command: str) -> str | None:
    """The script of a POSIX login-shell envelope, with its shell quoting read."""
    if _POSIX_SHELL.match(command) is None:
        return None
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    return argv[2] if len(argv) == 3 else None


def is_routed_deny(row: Any, bound: set[str]) -> bool:
    """The resident's containment deny of a bound call, which the hook replaced with the route."""
    return isinstance(row, dict) and _containment_deny(row) and _call_id(row) in bound
