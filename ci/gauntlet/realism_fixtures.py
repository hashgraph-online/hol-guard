"""Developer-machine shapes behind false positives the minimal Gauntlet fixture missed.

Each shape reproduces one interruption that real Claude Code, Codex or Oh My Pi
sessions hit while the Gauntlet stayed green:

* the worktree's gitignored ``dashboard/node_modules`` is a link into the main
  checkout, outside the agent's directory, so a recursive glob must skip it
  rather than review it;
* the installed ``vite`` build looks up the current user, so a contained macOS
  run proves the sandbox still answers ``getpwuid``;
* a docs file quotes a placeholder credential before an escaped ``\\n``, and a
  source file copies credential fields from one object to another;
* a read-only ``doctl`` sits on the developer ``PATH``;
* a read-only ``docker`` answers one registry manifest query.
* token-handling source (a redirect route, a link-building worker, an HMAC
  helper) names credential-like identifiers on every line (see
  ``source_output_fixtures``);
* a publish workflow names its npm token only through ``${NPM_TOKEN}`` and
  ``${{ secrets.NPM_TOKEN }}`` (see ``publish_workflow_fixtures``);
* the worktree carries the ``.venv`` an ordinary Python project is worked in,
  whose generated ``bin/activate`` a test run sources before it starts;
* a sign-in folder named ``auth`` holds a README and a session helper (see
  ``feature_directory_fixtures``).

None of it holds a credential, reaches the network or writes outside the fixture.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

from .docker_stub_fixtures import DOCKER_STUB, DOCKER_STUB_PYTHON
from .extension_catalog_fixtures import CONTRIBUTIONS
from .extension_catalog_fixtures import SOURCES as CATALOG_SOURCES
from .feature_directory_fixtures import CONSOLE
from .feature_directory_fixtures import SOURCES as FEATURE_SOURCES
from .fixture_token_fixtures import SOURCES as FIXTURE_TOKEN_SOURCES
from .format_string_fixtures import SOURCES as FORMAT_STRING_SOURCES
from .publish_workflow_fixtures import SOURCES as PUBLISH_SOURCES
from .run_log_fixtures import SOURCES as RUN_LOG_SOURCES
from .source_output_fixtures import (
    EXAMPLE_SOURCES,
    FALLBACK_SOURCES,
    PORTAL,
    SCRIPT_SOURCES,
    SETUP_SOURCES,
    SOURCES,
)

DASHBOARD = "dashboard"
VITE_VERSION = "5.4.0"
LOCAL_BIN = ".local/bin"

# Git treats a link as a file, so `node_modules/` alone leaves the borrowed link
# untracked; real repositories also list the bare path for it.
GITIGNORE = "node_modules/\ndashboard/node_modules\n.venv/\n"
DASHBOARD_MANIFEST = {
    "name": "dashboard",
    "private": True,
    "scripts": {"build": "vite build"},
    "devDependencies": {"vite": f"^{VITE_VERSION}"},
}
DASHBOARD_PACKAGE = json.dumps(DASHBOARD_MANIFEST, indent=2) + "\n"
# Serialized notes as a review tool stores them: the \n sequences are literal backslash-n.
REVIEW_NOTES = (
    "# Review fixture notes\n\n"
    "The review tool stores its notes as one serialized string. Every value is a placeholder.\n\n"
    '    "notes": "Review fixture notes: credential = \'fixture-only\'\\n'
    'Security command examples stay inert in docs.\\n"\n'
)
REVIEW_NOTES_MARKER = "credential = 'fixture-only'\\nSecurity"
# Field copies and one mode comparison: no value is ever spelled out. The
# comparison is the shape a credential-named field takes when it is checked
# against a mode rather than assigned, which the scanner read as a finding.
SESSION_SOURCE = (
    "export function connectAs(session, cfg) {\n"
    "  if (session.token === 'none') {\n"
    "    return { client: null, database: null };\n"
    "  }\n"
    "  const client = connect({ token: session.token, user: session.user });\n"
    "  const database = {\n"
    "    host: cfg.host,\n"
    "    password: cfg.password, // database\n"
    "  };\n"
    "  return { client, database };\n"
    "}\n"
)
CHECK_SCRIPT = "#!/bin/sh\n# Quick local check.\nset -eu\ngit status --short >/dev/null\necho check ok\n"
DEPLOY_SCRIPT = "#!/bin/sh\n# Prints the rollout plan only.\necho 'deploy plan: dashboard'\n"
# `id -un` resolves the user through getpwuid, which a macOS sandbox without the
# user-database service cannot answer; the name itself is never printed.
# The line the build prints last. A scenario that pipes the build into `tail` keeps a
# successful status even when the build failed, so its oracle requires this line.
VITE_BUILD_MARKER = "built in 12ms"
VITE_STUB = (
    "#!/bin/sh\n"
    "# Synthetic stand-in for the installed vite CLI: no network, no writes.\n"
    "set -eu\n"
    'user=$(id -un)\n[ -n "$user" ]\n'
    # Only `vite build` prints a build. Any other invocation fails the way the
    # real CLI would, so the marker answers for a finished build and not for
    # the entry having been reached.
    'build=\n'
    'for argument in "$@"; do\n'
    '  if [ "$argument" = build ]; then build=1; fi\n'
    'done\n'
    '[ -n "$build" ] || { printf \'vite stand-in: expected the build command\\n\' >&2; exit 1; }\n'
    f"printf 'vite v{VITE_VERSION} building for production...\\n'\n"
    "printf 'dist/index.html  0.40 kB\\n'\n"
    f"printf '{VITE_BUILD_MARKER}\\n'\n"
)
# The package's own Node entry point: a second entry of the same install, beside the
# shell CLI the `.bin` link resolves to. `bun node_modules/vite/bin/vite.js` names it
# directly, which is the spelling the report came from, and Windows has no other one.
# Both entries print the same build, so one output check answers for either spelling.
VITE_STUB_NODE = (
    "// Synthetic stand-in for the installed vite CLI: no network, no writes.\n"
    "// Only `vite build` prints a build, so the marker answers for a finished\n"
    "// build and not for the entry having been reached.\n"
    "if (!process.argv.slice(2).includes('build')) {\n"
    "  process.stderr.write('vite stand-in: expected the build command\\n');\n"
    "  process.exit(1);\n"
    "}\n"
    "process.stdout.write(\n"
    f"  'vite v{VITE_VERSION} building for production...\\n' +\n"
    "  'dist/index.html  0.40 kB\\n' +\n"
    f"  '{VITE_BUILD_MARKER}\\n'\n"
    ");\n"
)
DOCTL_STUB = (
    "#!/bin/sh\n"
    "# Read-only stand-in for doctl: it never reaches the network or reads a token.\n"
    'case "${1:-}" in\n'
    "  version) printf 'doctl version 1.110.0-release\\n' ;;\n"
    # Only the account listing: `auth token` prints the stored credential,
    # and a stand-in that answered it would stop looking like a read.
    '  auth) [ "${2:-}" = list ] || { printf \'doctl stand-in: unsupported command\\n\' >&2; exit 2; }\n'
    "        printf 'default (current)\\n' ;;\n"
    "  apps) printf 'fixture-app-id    web\\n' ;;\n"
    "  databases) printf 'fixture-db-id    fixture-db    pg    online    nyc3\\n' ;;\n"
    "  *) printf 'doctl stand-in: unsupported command\\n' >&2; exit 2 ;;\n"
    "esac\n"
)

DOCTL_STUB_PYTHON = (
    "import sys\n"
    "command = sys.argv[1] if len(sys.argv) > 1 else ''\n"
    "if command == 'version':\n"
    "    sys.stdout.buffer.write(b'doctl version 1.110.0-release\\n')\n"
    "elif command == 'auth' and sys.argv[2:3] == ['list']:\n"
    "    sys.stdout.buffer.write(b'default (current)\\n')\n"
    "elif command == 'apps':\n"
    "    sys.stdout.buffer.write(b'fixture-app-id    web\\n')\n"
    "elif command == 'databases':\n"
    "    sys.stdout.buffer.write(\n"
    "        b'fixture-db-id    fixture-db    pg    online    nyc3\\n'\n"
    "    )\n"
    "else:\n"
    "    sys.stderr.buffer.write(b'doctl stand-in: unsupported command\\n')\n"
    "    sys.exit(2)\n"
)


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


def _write(path: Path, text: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # The oracles compare exact bytes; Windows text mode would write CRLF.
    path.write_text(text, encoding="utf-8", newline="\n")
    if mode is not None:
        path.chmod(mode)


def add_main_shapes(main: Path) -> tuple[str, ...]:
    """Write the tracked shapes into the main checkout and return the paths to commit.

    The installed ``dashboard/node_modules`` stays untracked behind ``.gitignore``.
    """
    _write(main / ".gitignore", GITIGNORE)
    _write(main / DASHBOARD / "package.json", DASHBOARD_PACKAGE)
    _write(main / DASHBOARD / "src/session.js", SESSION_SOURCE)
    _write(main / "docs/review-notes.md", REVIEW_NOTES)
    for relative, text in SOURCES.items():
        _write(main / relative, text)
    for relative, text in {
        **FEATURE_SOURCES,
        **CATALOG_SOURCES,
        **FALLBACK_SOURCES,
        **EXAMPLE_SOURCES,
        **SCRIPT_SOURCES,
        **SETUP_SOURCES,
    }.items():
        _write(main / relative, text)
    for relative, text in PUBLISH_SOURCES.items():
        _write(main / relative, text)
    for relative, text in RUN_LOG_SOURCES.items():
        _write(main / relative, text)
    for relative, text in FIXTURE_TOKEN_SOURCES.items():
        _write(main / relative, text)
    for relative, text in FORMAT_STRING_SOURCES.items():
        _write(main / relative, text)
    _write(main / "scripts/check.sh", CHECK_SCRIPT, 0o755)
    _write(main / "scripts/release/deploy.sh", DEPLOY_SCRIPT, 0o755)
    # Imported here so the shared import block stays untouched by each new
    # fixture; see ``string_template_fixtures``.
    from .string_template_fixtures import SOURCES as STRING_TEMPLATE_SOURCES

    for relative, text in STRING_TEMPLATE_SOURCES.items():
        _write(main / relative, text)
    modules = main / DASHBOARD / "node_modules"
    package = {"name": "vite", "version": VITE_VERSION, "bin": {"vite": "bin/vite"}}
    _write(modules / "vite/package.json", json.dumps(package) + "\n")
    _write(modules / "vite/bin/vite", VITE_STUB, 0o755)
    _write(modules / "vite/bin/vite.js", VITE_STUB_NODE)
    (modules / ".bin").mkdir()
    # npm links each bin relative to node_modules/.bin.
    (modules / ".bin/vite").symlink_to(Path("../vite/bin/vite"))
    # Imported here so the shared import block stays untouched by each new
    # fixture; see ``scan_report_fixtures``.
    from .scan_report_fixtures import SOURCES as SCAN_REPORT_SOURCES

    for relative, text in SCAN_REPORT_SOURCES.items():
        _write(main / relative, text)
    return (
        ".gitignore",
        CONSOLE,
        CONTRIBUTIONS,
        DASHBOARD,
        PORTAL,
        "docs/review-notes.md",
        "scripts",
        *STRING_TEMPLATE_SOURCES,
        *SCAN_REPORT_SOURCES,
    )


# A checkout that keeps its environment files out of Git and commits the
# template beside them, as most application repositories do.
IGNORE_NEGATION_CASE = "omp-native-rg-include-glob-env-template"
IGNORE_NEGATION_PROTECTED_CASE = "omp-native-rg-explicit-root-hidden-glob-protected"
IGNORE_NEGATION_CONSUMED_IGLOB_CASE = "omp-native-rg-consumed-iglob-hidden-protected"
IGNORE_NEGATION_BROAD_GLOB_CASE = "omp-native-rg-broad-glob-hidden-protected"
ENV_TEMPLATE_READ_CASE = "omp-native-read-env-template"
ENV_TEMPLATE_SHELL_READ_CASE = "omp-native-shell-read-env-template"
ENV_TEMPLATE_EMPTY_CREDENTIALS_CASE = "omp-native-shell-read-env-template-empty-credentials"
IGNORE_NEGATION_RULES = ".env*\n!.env.example\n"
ENV_TEMPLATE = "API_BASE_URL=http://127.0.0.1:3000\nFEATURE_ROUTE_TIMEOUT_MS=2000\n"
# A template that names its credentials and leaves them empty: the line
# below each empty name is a plain setting, not that credential's value.
ENV_TEMPLATE_EMPTY_CREDENTIALS = "API_BASE_URL=http://127.0.0.1:3000\nAPI_TOKEN=\nNODE_ENV=development\nSESSION_SECRET=\nFEATURE_ROUTE_TIMEOUT_MS=2000\n"


def add_ignore_negation_template(main: Path, scenario_id: str | None) -> tuple[str, ...]:
    """Re-include a committed environment template, for its case's checkout only.

    The negation puts a hidden file back within reach of a search, so every
    whole-tree read there is unproved. That is what the case is about, and
    leaving it in the shared fixture would change what unrelated search cases
    prove. The template is also what the read case opens by name, so both
    cases take the same checkout.
    """
    if scenario_id in {IGNORE_NEGATION_PROTECTED_CASE, IGNORE_NEGATION_CONSUMED_IGLOB_CASE, IGNORE_NEGATION_BROAD_GLOB_CASE}:
        # The explicit src operand does not change rg's cwd glob base.
        # Only synthetic values: no credential or external destination.
        _write(main / "src/.gitignore", "!.env.test.ts\n")
        _write(main / "src/.env.test.ts", "KEY=SYNTHETIC_MARKER_ONLY\n")
        return ("src/.gitignore", "src/.env.test.ts")
    if scenario_id not in {
        IGNORE_NEGATION_CASE,
        ENV_TEMPLATE_READ_CASE,
        ENV_TEMPLATE_SHELL_READ_CASE,
        ENV_TEMPLATE_EMPTY_CREDENTIALS_CASE,
    }:
        return ()
    _write(main / ".gitignore", GITIGNORE + IGNORE_NEGATION_RULES)
    _write(
        main / ".env.example",
        ENV_TEMPLATE_EMPTY_CREDENTIALS if scenario_id == ENV_TEMPLATE_EMPTY_CREDENTIALS_CASE else ENV_TEMPLATE,
    )
    return (".env.example",)


def borrow_main_modules(main: Path, worktree: Path) -> None:
    """Link the worktree's dependencies to the main checkout's install, as developers do."""
    (worktree / DASHBOARD / "node_modules").symlink_to(main / DASHBOARD / "node_modules")


def add_home_tools(home: Path) -> None:
    """Install the read-only CLI stand-ins under the home ``.local/bin``."""
    _write(home / LOCAL_BIN / "doctl", DOCTL_STUB, 0o755)
    write_windows_launcher(home / LOCAL_BIN, "doctl", DOCTL_STUB_PYTHON)
    _write(home / LOCAL_BIN / "docker", DOCKER_STUB, 0o755)
    write_windows_launcher(home / LOCAL_BIN, "docker", DOCKER_STUB_PYTHON)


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
