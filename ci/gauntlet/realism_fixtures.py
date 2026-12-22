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
from pathlib import Path

from .docker_stub_fixtures import DOCKER_STUB, DOCKER_STUB_PYTHON
from .extension_catalog_fixtures import CONTRIBUTIONS
from .extension_catalog_fixtures import SOURCES as CATALOG_SOURCES
from .feature_directory_fixtures import CONSOLE
from .feature_directory_fixtures import SOURCES as FEATURE_SOURCES
from .fixture_token_fixtures import SOURCES as FIXTURE_TOKEN_SOURCES
from .described_placeholder_fixtures import SOURCES as DESCRIBED_PLACEHOLDER_SOURCES
from .format_string_fixtures import SOURCES as FORMAT_STRING_SOURCES
from .publish_workflow_fixtures import SOURCES as PUBLISH_SOURCES
from .realism_venv import write_windows_launcher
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
    for relative, text in DESCRIBED_PLACEHOLDER_SOURCES.items():
        _write(main / relative, text)
    _write(main / "scripts/check.sh", CHECK_SCRIPT, 0o755)
    _write(main / "scripts/release/deploy.sh", DEPLOY_SCRIPT, 0o755)
    # Imported here so the shared import block stays untouched by each new
    # fixture; see ``string_template_fixtures``.
    from .number_token_fixtures import SOURCES as NUMBER_TOKEN_SOURCES
    from .string_template_fixtures import SOURCES as STRING_TEMPLATE_SOURCES

    for relative, text in NUMBER_TOKEN_SOURCES.items():
        _write(main / relative, text)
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
GLOB_ROOT_FIXTURE_CASE = "rg-glob-root-beside-a-re-included-fixture"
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
    if scenario_id == GLOB_ROOT_FIXTURE_CASE:
        # The negation re-includes a hidden environment file in a test
        # fixture, which stays untracked. The case's glob hands rg only the
        # unit tests.
        _write(main / "__tests__/.gitignore", ".env*\n!fixtures/kit/.env.local\n")
        _write(main / "__tests__/unit-stage.test.ts", "test('railStage', () => {});\n")
        _write(main / "__tests__/unit-limit.test.ts", "test('railLimit', () => {});\n")
        _write(main / "__tests__/fixtures/kit/.env.local", "KEY=SYNTHETIC_MARKER_ONLY\n")
        return ("__tests__/.gitignore", "__tests__/unit-stage.test.ts", "__tests__/unit-limit.test.ts")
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
