"""Guard's own sink as its hook starts it on Windows.

The daemon hands a contained call to Guard's own CLI, started by the interpreter Guard runs in.
The words are the ones macOS and Linux use. Only the paths differ: the interpreter is
``Scripts\\python.exe``, the packages are in ``Lib/site-packages`` and a folder may be written
with backslashes. The form is held as strictly as the POSIX one, so another interpreter, another
environment's packages or one more word is not Guard's sink.

The hook can also start the native runtime directly. Those are the POSIX words again, behind the
runtime the installed packages hold, and they are read here with the same strictness.
"""

from __future__ import annotations

import re
import shlex

from .codex_contained import _NATIVE_FLAGS, _plainly_quoted

# Evidence writes the operator's home as a placeholder, so a path under it starts with that
# instead of a drive.
_ROOT = r"(?:[A-Za-z]:|\{\{operator_home\}\})"
# Characters a shell acts on are left out: a bare word holding one is more than one command.
_PART = r"[^\\/:*?\"<>|'\r\n;&$()`]+"
_PYTHON = re.compile(_ROOT + r"(?:[\\/]" + _PART + r")*[\\/]Scripts[\\/]python\.exe", re.IGNORECASE)
_RUNTIME = re.compile(
    _ROOT + r"(?:[\\/]" + _PART + r")*[\\/]codex_plugin_scanner[\\/]_native[\\/]hol-guard-runtime\.exe", re.IGNORECASE
)
_BOOTSTRAP = re.compile(
    r"import sys;sys\.path\.insert\(0, '(" + _ROOT + r"(?:/" + _PART + r")+)'\);"
    r"from codex_plugin_scanner\.cli import main;raise SystemExit\(main\(sys\.argv\[1:\]\)\)"
)
_GUARD_HOME = "{{fixture}}/guard-home"


def _spelling(path: str) -> str:
    """One spelling of a Windows path: its case and the slash used do not name another file."""
    return path.replace("\\", "/").casefold()


def _dotted(path: str) -> bool:
    return any(part in {".", ".."} for part in path.split("/"))


def _case_words(words: list[str]) -> list[str]:
    """``words`` with the case's own Guard home in the spelling the judge compares with."""
    return [_GUARD_HOME if word == _GUARD_HOME.replace("/", "\\") else word for word in words]


def windows_native_sink_flags(command: str) -> list[str] | None:
    """The flag words of the installed native runtime's own sink on Windows, else ``None``.

    As for the Python sink, only the case's own Guard home is respelled.
    """
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    if not _plainly_quoted(command, argv) or len(argv) != 2 + 2 * len(_NATIVE_FLAGS):
        return None
    if _RUNTIME.fullmatch(argv[0]) is None or _dotted(_spelling(argv[0])) or argv[1] != "contained-workspace-sink":
        return None
    return _case_words(argv[2:])


def windows_python_sink_flags(command: str) -> list[str] | None:
    """The flag words of Guard's own sink started by its Python on Windows, else ``None``.

    The case's own Guard home comes back in the spelling the judge compares with. Any other
    folder is returned as written, so it stays another folder.
    """
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    if not _plainly_quoted(command, argv) or len(argv) != 6 + 2 * len(_NATIVE_FLAGS):
        return None
    bootstrap = _BOOTSTRAP.fullmatch(argv[3])
    if (
        _PYTHON.fullmatch(argv[0]) is None
        or argv[1:3] != ["-I", "-c"]
        or bootstrap is None
        or argv[4:6] != ["guard", "execute-contained-test"]
    ):
        return None
    environment = _spelling(argv[0]).removesuffix("/scripts/python.exe")
    if _dotted(environment):
        return None
    if _spelling(bootstrap.group(1)) != f"{environment}/lib/site-packages":
        return None
    return _case_words(argv[6:])
