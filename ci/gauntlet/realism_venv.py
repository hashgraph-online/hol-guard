"""The project ``.venv`` a worked Python checkout carries.

The activation script is the generated one, interpreter and test runner
included, so a case that sources it exercises the shapes a hand-written script
never has. On Windows the environment holds copies of the base install's venv
launcher, as ``python -m venv`` leaves them.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path


def _write(path: Path, text: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # The oracles compare exact bytes; Windows text mode would write CRLF.
    path.write_text(text, encoding="utf-8", newline="\n")
    if mode is not None:
        path.chmod(mode)


VENV = ".venv"
# A lane may name the installed interpreter fixture environments are built
# from. The Windows ARM64 lane runs Guard in an emulated x64 Python, which
# cannot start inside Guard's AppContainer, so its environments use the
# machine's native all-users Python instead.
FIXTURE_BASE_PYTHON = "GUARD_GAUNTLET_FIXTURE_BASE_PYTHON"


def base_interpreter() -> Path:
    """The real interpreter a ``uv venv`` links its own ``bin/python`` to.

    A virtualenv is a directory of links and generated scripts around an
    installed interpreter; the stand-ins below only look like the ones a
    developer works in if they point at a real one.
    """
    # The override only picks the interpreter. The package layout and the
    # recorded version still come from the running one, which matches it only
    # on the Windows lane that sets it.
    override = os.environ.get(FIXTURE_BASE_PYTHON) if os.name == "nt" else None
    base = override or getattr(sys, "_base_executable", None) or sys.executable
    return Path(base).resolve()


def pyvenv_cfg(base: Path) -> str:
    """The marker ``uv venv`` writes, naming the interpreter it was built from."""
    version = ".".join(str(part) for part in sys.version_info[:3])
    return (
        f"home = {base.parent}\n"
        "implementation = CPython\n"
        "uv = 0.9.26\n"
        f"version_info = {version}\n"
        "include-system-site-packages = false\n"
        "prompt = project-feature\n"
    )
# The script a virtualenv generates, in its own shape: a `deactivate` function,
# a `pydoc` function that runs the interpreter the activation puts on PATH,
# command substitutions, and `hash -r` so the shell forgets the old lookups.
# Nothing here is written by hand, and a developer sources it all day long.
ACTIVATE = """# This file must be used with "source bin/activate" *from bash*
# you cannot run it directly

deactivate () {
    unset -f pydoc >/dev/null 2>&1 || true

    if ! [ -z "${_OLD_VIRTUAL_PATH:+_}" ] ; then
        PATH="$_OLD_VIRTUAL_PATH"
        export PATH
        unset _OLD_VIRTUAL_PATH
    fi
    if ! [ -z "${_OLD_VIRTUAL_PYTHONHOME+_}" ] ; then
        PYTHONHOME="$_OLD_VIRTUAL_PYTHONHOME"
        export PYTHONHOME
        unset _OLD_VIRTUAL_PYTHONHOME
    fi

    # The hash command must be called to get it to forget past commands.
    hash -r 2>/dev/null

    if ! [ -z "${_OLD_VIRTUAL_PS1+_}" ] ; then
        PS1="$_OLD_VIRTUAL_PS1"
        export PS1
        unset _OLD_VIRTUAL_PS1
    fi

    unset VIRTUAL_ENV
    unset VIRTUAL_ENV_PROMPT
    if [ ! "${1-}" = "nondestructive" ] ; then
        unset -f deactivate
    fi
}

# unset irrelevant variables
deactivate nondestructive

VIRTUAL_ENV='__VIRTUAL_ENV__'
if ([ "$OSTYPE" = "cygwin" ] || [ "$OSTYPE" = "msys" ]) && $(command -v cygpath &> /dev/null) ; then
    VIRTUAL_ENV=$(cygpath -u "$VIRTUAL_ENV")
fi
export VIRTUAL_ENV

_OLD_VIRTUAL_PATH="$PATH"
PATH="$VIRTUAL_ENV/bin:$PATH"
export PATH

if [ "xproject-feature" != x ] ; then
    VIRTUAL_ENV_PROMPT="project-feature"
else
    VIRTUAL_ENV_PROMPT=$(basename "$VIRTUAL_ENV")
fi
export VIRTUAL_ENV_PROMPT

# unset PYTHONHOME if set
if ! [ -z "${PYTHONHOME+_}" ] ; then
    _OLD_VIRTUAL_PYTHONHOME="$PYTHONHOME"
    unset PYTHONHOME
fi

if [ -z "${VIRTUAL_ENV_DISABLE_PROMPT-}" ] ; then
    _OLD_VIRTUAL_PS1="${PS1-}"
    PS1="(${VIRTUAL_ENV_PROMPT}) ${PS1-}"
    export PS1
fi

# Make sure to unalias pydoc if it's already there
alias pydoc 2>/dev/null >/dev/null && unalias pydoc || true

pydoc () {
    python -m pydoc "$@"
}

# The hash command must be called to get it to forget past commands.
hash -r 2>/dev/null || true
"""
def venv_pytest_stub(venv: Path) -> str:
    """The console script an installed pytest leaves in a virtualenv's ``bin``.

    Its shebang names the environment's own interpreter, the way every
    generated entry point does, and it refuses to report a pass unless that
    interpreter is the one running it. Activating the environment and running
    the environment's own ``bin/pytest`` are the same work, so a case proves
    the sourced script took effect either way.
    """
    return (
        f"#!{venv}/bin/python\n"
        '"""Synthetic stand-in for the installed pytest: no network, no writes."""\n'
        "import sys\n"
        "\n"
        f"if sys.prefix != {str(venv)!r}:\n"
        '    sys.stderr.write("pytest stand-in: not the virtualenv interpreter\\n")\n'
        "    raise SystemExit(1)\n"
        'print(".....")\n'
        'print("5 passed in 0.12s")\n'
    )


def venv_pytest_module(venv: Path) -> str:
    """The importable ``pytest`` an install leaves in a virtualenv's site packages.

    ``python -m pytest`` reads this module rather than the console script, and a
    host that holds several Pythons is told which one to run by naming its
    version, so both spellings have to find the same suite. It refuses to report
    a pass unless the environment's own interpreter imported it.
    """
    # Guard's Windows contained pytest runs a credential-filtered copy of the
    # workspace, so there the environment's own interpreter reports the copy's
    # `.venv` as its prefix rather than this path. The module moves with that
    # copy, so its own `Lib/site-packages` names the environment it belongs to.
    own_prefix = (
        "os.path.normcase(os.path.normpath(sys.prefix)) != "
        "os.path.normcase(os.path.normpath(os.path.join(os.path.dirname(__file__), '..', '..')))"
        if os.name == "nt"
        else f"sys.prefix != {str(venv)!r}"
    )
    return (
        '"""Synthetic stand-in for the installed pytest: no network, no writes."""\n'
        "import os\n"
        "import sys\n"
        "\n"
        f"if {own_prefix}:\n"
        '    sys.stderr.write("pytest stand-in: not the virtualenv interpreter\\n")\n'
        "    raise SystemExit(1)\n"
        'print(".....")\n'
        'print("5 passed in 0.12s")\n'
    )


VENV_PYTEST_STUB_PYTHON = (
    "print('.....')\n"
    "print('5 passed in 0.12s')\n"
)


def activate_script(venv: Path) -> str:
    """The activation script a virtualenv generates for ``venv``."""
    return ACTIVATE.replace("__VIRTUAL_ENV__", str(venv))


def write_windows_launcher(bin_dir: Path, name: str, source: str) -> None:
    """Give a stand-in a ``.cmd`` launcher on Windows, running a Python copy of it.

    Oh My Pi's shell resolves commands through PATHEXT on Windows, so an
    extensionless script never runs there. Batch arguments are quoted by the
    launcher, so the Python copy still sees the exact argv.
    """
    if os.name != "nt":
        return
    _write(bin_dir / f"{name}.py", source)
    launcher = f'@"{sys.executable}" -I "%~dp0{name}.py" %*\r\n'
    (bin_dir / f"{name}.cmd").write_text(launcher, encoding="utf-8", newline="")


def _link(path: Path, target: Path) -> None:
    """Link an environment's ``bin`` entry at the interpreter it was built from.

    Windows virtualenvs copy the interpreter rather than link it, and creating a
    symlink there needs a privilege an ordinary developer does not run with, so
    the launchers written beside this carry the environment on that platform.
    """
    if os.name == "nt":
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or path.exists():
        path.unlink()
    path.symlink_to(target)


def add_worktree_venv(worktree: Path) -> None:
    """Write the project's ``.venv``, as `uv venv` leaves one in a worked checkout.

    The activation script is the generated one, interpreter and test runner
    included, so a case that sources it exercises the shapes a hand-written
    script never has.
    """
    venv = worktree / VENV
    base = base_interpreter()
    _write(venv / "pyvenv.cfg", pyvenv_cfg(base))
    _write(venv / "bin/activate", activate_script(venv))
    for name in ("python", "python3"):
        _link(venv / "bin" / name, base)
    _write(venv / "bin/pytest", venv_pytest_stub(venv), 0o755)
    write_windows_launcher(venv / "bin", "pytest", VENV_PYTEST_STUB_PYTHON)
    _copy_windows_interpreter(venv, base)
    packages = venv / (
        "Lib/site-packages"
        if os.name == "nt"
        else f"lib/python{sys.version_info[0]}.{sys.version_info[1]}/site-packages"
    )
    _write(packages / "pytest.py", venv_pytest_module(venv))


def _copy_windows_interpreter(venv: Path, base: Path) -> None:
    """Copy the launcher ``python -m venv`` gives a Windows environment.

    It reads the ``pyvenv.cfg`` above its directory and starts the base
    interpreter that file names, so the environment holds an interpreter of its
    own, which Guard's Windows contained pytest runs inside its copy. The
    launcher comes from that base install, so both run on the same machine type.
    """
    if os.name != "nt":
        return
    scripts = base.parent / "Lib" / "venv" / "scripts" / "nt"
    # CPython 3.13 renamed the launcher it ships here to `venvlauncher.exe`.
    launcher = next(
        (path for path in (scripts / "python.exe", scripts / "venvlauncher.exe") if path.is_file()),
        None,
    )
    if launcher is None:
        raise FileNotFoundError(f"base Python has no venv launcher in {scripts}")
    (venv / "bin").mkdir(parents=True, exist_ok=True)
    # `python3` names the environment's interpreter on POSIX. Without a copy under that name, an
    # activated shell's `python3` falls through to the next one on the search path, such as a base
    # install's own `python3.exe`, and the command no longer runs inside the environment at all.
    for name in ("python.exe", "python3.exe"):
        shutil.copyfile(launcher, venv / "bin" / name)
