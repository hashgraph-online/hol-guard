"""Project trees the benign fixture writes: the toolchains a working checkout holds.

A real checkout is rarely Node, Python, Make, Go and Cargo at once, but each of
these entry points is a command shape agents run dozens of times an hour, and
none of them is interesting enough to review. They live beside the fixture's
git shapes rather than inside :mod:`tests.benign_fp_gate_fixture` so that each
file stays about one thing.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path

from ci.gauntlet.realism_venv import activate_script

# A source file the parent repository commits before any worktree exists, so
# the shapes that read a file's history have history to read. Every other file
# the fixture commits is a line or two, and `git blame -L1,20` on a four-line
# file fails for the range rather than for anything Guard decided, which would
# let a blame case pass while proving nothing.
COMMITTED_SOURCE = """export type ReportWindow = "24h" | "7d" | "30d";

export interface ReportRequest {
  window: ReportWindow;
  workspaceId: string;
  includeDrafts: boolean;
}

const WINDOW_HOURS: Record<ReportWindow, number> = {
  "24h": 24,
  "7d": 24 * 7,
  "30d": 24 * 30,
};

export function windowStart(request: ReportRequest, now: Date): Date {
  const hours = WINDOW_HOURS[request.window];
  return new Date(now.getTime() - hours * 60 * 60 * 1000);
}

export function describe(request: ReportRequest): string {
  const drafts = request.includeDrafts ? "with drafts" : "without drafts";
  return `${request.workspaceId}: ${request.window} ${drafts}`;
}
"""

# Express middleware an agent read in a real session and Guard withheld as a
# leaked secret: an `x-` header read into `token`, a `typeof` guard choosing
# `apiKey`, an arrow function with one parameter per line, and a fetch with
# `credentials: 'omit'`. None holds a credential.
MAINTENANCE_AUTH_SOURCE = """import type { NextFunction, Request, Response } from 'express';

export function readCapability(req: Request): string | undefined {
  const token = req.header('x-service-maintenance-token');
  return token;
}

export function readApiKey(req: Request): string | undefined {
  const rawApiKeyHeader = req.headers['x-api-key'];
  const apiKey = typeof rawApiKeyHeader === 'string' ? rawApiKeyHeader : undefined;
  return apiKey;
}

export const requireMaintenanceToken = (
  req: Request,
  res: Response,
  next: NextFunction,
) => {
  if (!readCapability(req)) {
    res.status(401).end();
    return;
  }
  next();
};

export async function loadPublicPlugins(url: string): Promise<unknown> {
  const response = await fetch(url, {
    credentials: 'omit',
  });
  return response.json();
}
"""


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


_NODE_PACKAGES = {"vite": "7.1.5", "vitest": "3.2.4", "wrangler": "4.20.0"}
# The rest of the toolchain a working project installs: type checker, linter,
# formatter, second test runner, TypeScript runner and task runner. Each entry
# names the binaries npm links, which for TypeScript is not the package name.
_NODE_TOOLS = {
    "typescript": ("5.9.2", ("tsc",)),
    "eslint": ("9.33.0", ("eslint",)),
    "prettier": ("3.6.2", ("prettier",)),
    "jest": ("30.0.5", ("jest",)),
    "tsx": ("4.20.3", ("tsx",)),
    "turbo": ("2.5.5", ("turbo",)),
    "lint-staged": ("16.1.2", ("lint-staged",)),
    # Runs the project's own scripts and installs nothing. Its launcher has to
    # be here for a case that spells it from `.bin` to measure the route rather
    # than a missing program, which contains on its own.
    "npm-run-all": ("4.1.5", ("npm-run-all", "run-s", "run-p")),
    # The browser test runner a web project installs. Its `playwright` binary
    # also screenshots the project's own dev server, which is how an agent
    # checks a page it changed.
    "@playwright/test": ("1.55.0", ("playwright",)),
}
_TOOL_SCRIPTS = {"lint": "eslint .", "typecheck": "tsc --noEmit", "format": "prettier --check ."}
# The suite split into named parts, which is how a project with more than one
# kind of test spells them. The route reads the body rather than the name, so
# the fixture holds a runner body and a read-only tool body under the same
# `test:` family. The third spells the same finishing Vitest run with the
# option rather than the verb, which is how a project that passes reporting
# options writes it, and the fourth names Bun's own runner, which is what a
# Bun project's test entry holds. The fifth names the test files tsx runs,
# which is how a project without a runner package spells its suite.
_TEST_FAMILY_SCRIPTS = {
    "test:unit": "vitest run tests/",
    "test:types": "tsc --noEmit",
    "test:ci": "vitest --run --reporter dot",
    "test:bun": "bun test",
    "test:tsx": "tsx --test tests/sample.test.ts",
}
_INSTALLED_PACKAGES = _NODE_PACKAGES | {name: version for name, (version, _) in _NODE_TOOLS.items()}


def _node_toolchain(workspace: Path, *, tools: bool = False) -> None:
    packages = dict(_NODE_PACKAGES)
    if tools:
        packages |= {name: version for name, (version, _) in _NODE_TOOLS.items()}
    dependencies = {name: f"^{version}" for name, version in packages.items()}
    locked = {
        f"node_modules/{name}": {"version": version, "integrity": "sha512-fixture"}
        for name, version in packages.items()
    }
    extra = (_TOOL_SCRIPTS | _TEST_FAMILY_SCRIPTS) if tools else {}
    scripts = {"build": "vite build", "test": "vitest run"} | extra
    manifest = {"private": True, "scripts": scripts, "devDependencies": dependencies}
    _write(workspace / "package.json", json.dumps(manifest) + "\n")
    _write(workspace / "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": locked}) + "\n")
    # Agents reach for `yarn build` in a checkout that carries a yarn lockfile, not only `npm run`.
    _write(workspace / "yarn.lock", _yarn_lockfile(packages))
    _write(workspace / "tests" / "sample.test.ts", "export const sample = 1;\n")
    for name, version in _NODE_PACKAGES.items():
        _node_package(workspace, name, version)
    if not tools:
        return
    for name, (version, binaries) in _NODE_TOOLS.items():
        _node_package(workspace, name, version, binaries)
    _write(workspace / "tsconfig.json", json.dumps({"compilerOptions": {"strict": True, "noEmit": True}}) + "\n")
    # A generated type-check project, the way a repository script writes one: it
    # keeps the no-emit mode in the file and is run as `tsc -p` with no option.
    _write(workspace / "tsconfig.check.json", json.dumps({"extends": "./tsconfig.json"}) + "\n")
    _write(workspace / "eslint.config.js", "export default [];\n")
    _write(workspace / ".prettierrc", "{}\n")


def _sibling_test_runner(repository: Path) -> None:
    """Jest installed at a checkout's root: its launcher loads the CLI package, as the real one does."""
    modules = repository / "node_modules"
    _write(modules / "jest" / "package.json", json.dumps({"name": "jest", "version": "30.0.5"}) + "\n")
    _write(
        modules / "jest" / "bin" / "jest.js",
        "#!/usr/bin/env node\nconst importLocal = require('import-local');\n"
        "if (!importLocal(__filename)) {\n  require('jest-cli/bin/jest');\n}\n",
    )
    _write(modules / "import-local" / "index.js", "module.exports = () => false;\n")
    _write(modules / "jest-cli" / "bin" / "jest.js", "console.log('jest-cli 30.0.5');\n")
    _write(repository / "jest.config.js", "module.exports = {};\n")


def _yarn_lockfile(packages: dict[str, str]) -> str:
    """A classic ``yarn.lock``, the file that makes ``yarn build`` the project's spelling."""
    entries = [
        f'"{name}@^{version}":\n  version "{version}"\n  resolved "https://registry.yarnpkg.com/{name}"\n'
        for name, version in packages.items()
    ]
    return "# yarn lockfile v1\n\n" + "\n".join(entries)


# The launcher each package really publishes, where it is not ``bin/<binary>.js``.
# Guard resolves a ``.bin`` launcher by looking for the installed entry the
# package names, so a fixture that writes every launcher under ``bin/`` leaves
# those runners unrecognised and scores every spelling of them a plain allow.
_PACKAGE_LAUNCHERS = {
    ("vitest", "vitest"): "vitest.mjs",
    ("@playwright/test", "playwright"): "cli.js",
    ("typescript", "tsc"): "bin/tsc",
    ("prettier", "prettier"): "bin/prettier.cjs",
    ("npm-run-all", "npm-run-all"): "bin/npm-run-all/index.js",
    ("npm-run-all", "run-s"): "bin/run-s/index.js",
    ("npm-run-all", "run-p"): "bin/run-p/index.js",
}


def _node_package(workspace: Path, name: str, version: str, binaries: tuple[str, ...] = ()) -> None:
    """One installed package with its ``node_modules/.bin`` shims, as npm links them."""
    binaries = binaries or (name,)
    launchers = {
        binary: _PACKAGE_LAUNCHERS.get((name, binary), f"bin/{binary}.js") for binary in binaries
    }
    package = workspace / "node_modules" / name
    manifest = {
        "name": name,
        "version": version,
        "bin": {binary: f"./{launcher}" for binary, launcher in launchers.items()},
    }
    _write(package / "package.json", json.dumps(manifest) + "\n")
    for binary, launcher in launchers.items():
        script = package / launcher
        _write(script, f"#!/usr/bin/env node\nconsole.log('{binary} {version}');\n")
        script.chmod(0o755)
        shim = workspace / "node_modules" / ".bin" / binary
        shim.parent.mkdir(parents=True, exist_ok=True)
        shim.symlink_to(Path("..") / name / launcher)


def _pnpm_store_package(workspace: Path, name: str, version: str) -> None:
    """One package installed the way pnpm and Bun install: a content store below
    ``node_modules/.pnpm``, with the project's own entry and its ``.bin`` shim
    linked into it."""
    project = {"name": "@acme/codegen-app", "version": "1.4.0", "devDependencies": {name: f"^{version}"}}
    _write(workspace / "package.json", json.dumps(project, indent=2) + "\n")
    store = workspace / "node_modules" / ".pnpm" / f"{name}@{version}" / "node_modules" / name
    manifest = {"name": name, "version": version, "bin": {name: f"bin/{name}.js"}}
    _write(store / "package.json", json.dumps(manifest) + "\n")
    launcher = store / "bin" / f"{name}.js"
    _write(launcher, f"#!/usr/bin/env node\nconsole.log('{name} {version}');\n")
    launcher.chmod(0o755)
    entry = workspace / "node_modules" / name
    entry.parent.mkdir(parents=True, exist_ok=True)
    entry.symlink_to(Path(".pnpm") / f"{name}@{version}" / "node_modules" / name)
    shim = workspace / "node_modules" / ".bin" / name
    shim.parent.mkdir(parents=True, exist_ok=True)
    shim.symlink_to(Path("..") / name / "bin" / f"{name}.js")


def _python_toolchain(workspace: Path) -> None:
    """Project virtualenv with the console scripts ``uv sync`` installs into it."""
    project = {
        "project": {"name": "fixture-app", "version": "0.1.0", "requires-python": ">=3.12"},
        "dependency-groups": {"dev": ["pytest>=8.4", "ruff>=0.12", "mypy>=1.17"]},
    }
    _write(workspace / "pyproject.toml", _toml(project))
    _write(workspace / "src" / "fixture_app" / "__init__.py", "VERSION = '0.1.0'\n")
    _write(workspace / "tests" / "test_fixture_app.py", "def test_version():\n    assert True\n")
    venv = workspace / ".venv"
    base = workspace / ".fixture-python" / "bin" / "python3"
    base.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(sys.executable, base)
    base.chmod(0o755)
    _write(venv / "pyvenv.cfg", f"home = {base.parent}\nversion = 3.12.3\ninclude-system-site-packages = false\n")
    # `pip` and `pip3` come with the environment itself, so a project reads
    # its installed packages through them as readily as it runs its tools.
    for name in ("pytest", "ruff", "mypy", "pip", "pip3"):
        script = venv / "bin" / name
        _write(script, f"#!/bin/sh\nexec echo '{name}'\n")
        script.chmod(0o755)
    packages = venv / "lib" / "python3.12" / "site-packages"
    _write(packages / "pytest" / "__init__.py", "__version__ = '8.4.1'\n")
    # `python -m pytest` is the other spelling agents reach for, and it reads
    # the package's entry module rather than the console script.
    _write(packages / "pytest" / "__main__.py", "raise SystemExit(0)\n")
    # The script `source .venv/bin/activate` reads, which agents run before the
    # tools rather than spelling out `.venv/bin/`. It is the generated script,
    # not a short stand-in: the shapes that made Guard stop the command are the
    # ones a hand-written file does not have - a `deactivate` function body,
    # `unset -f`, an `alias`/`unalias` pair, command substitutions and
    # `hash -r`. A fixture without them proves nothing about a real venv.
    _write(venv / "bin" / "activate", activate_script(venv))
    # Keep the real executable's bytes and the venv's symlink, but place the
    # base in the fixture's executable roots. The gate never runs Python; a
    # link to the host's interpreter otherwise measures the runner's layout.
    (venv / "bin" / "python").symlink_to(base)
    (venv / "bin" / "python3").symlink_to("python")


def _toml(payload: dict[str, object]) -> str:
    """The subset of TOML this fixture writes: tables of scalars and string lists."""
    lines: list[str] = []
    for table, entries in payload.items():
        lines.append(f"[{table}]")
        for key, value in entries.items():  # pyright: ignore[reportAttributeAccessIssue]
            lines.append(f"{key} = {json.dumps(value)}")
        lines.append("")
    return "\n".join(lines)


def _build_toolchain(workspace: Path) -> None:
    """Make, Go and Cargo entry points beside the Node and Python ones."""
    _write(
        workspace / "Makefile",
        "build:\n\tnpm run build\n\ntest:\n\tnpm test\n\nlint:\n\tnpm run lint\n",
    )
    _write(workspace / "go.mod", "module example.invalid/fixture\n\ngo 1.23\n")
    _write(workspace / "main.go", 'package main\n\nfunc main() {\n\tprintln("fixture")\n}\n')
    _write(workspace / "main_test.go", 'package main\n\nimport "testing"\n\nfunc TestMain(t *testing.T) {}\n')
    # Agents move entry points into `cmd/` constantly; the move is only a real
    # shape when the destination directory already exists, because `mv` onto a
    # missing path renames the file instead of moving it into a directory.
    _write(workspace / "cmd" / "README.md", "Command entry points.\n")
    _write(workspace / "Cargo.toml", '[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2021"\n')
    _write(workspace / "src" / "lib.rs", "pub fn fixture() -> u8 {\n    1\n}\n")
    # A Maven project marker, so a lifecycle goal run from this root is the
    # local build it claims to be rather than a goal aimed at another tree.
    _write(
        workspace / "pom.xml",
        "<project><modelVersion>4.0.0</modelVersion>"
        "<groupId>example.invalid</groupId><artifactId>fixture</artifactId>"
        "<version>1.0.0</version></project>\n",
    )
    # JVM and autotools wrappers ship without an extension, and agents drive
    # them both directly and through an interpreter (`sh ./gradlew test`).
    for relative, body in (
        ("gradlew", "#!/bin/sh\necho gradle\n"),
        ("mvnw", "#!/bin/sh\necho maven\n"),
        ("scripts/bootstrap", "#!/bin/sh\necho bootstrap\n"),
    ):
        _write(workspace / relative, body)
        (workspace / relative).chmod(0o755)
    # `just` and `pre-commit` are the other two task runners agents drive from a checkout root.
    _write(workspace / "justfile", "build:\n    npm run build\n\ntest:\n    npm test\n")
    _write(
        workspace / ".pre-commit-config.yaml",
        "repos:\n  - repo: local\n    hooks:\n      - id: lint\n        name: lint\n"
        "        entry: npm run lint\n        language: system\n",
    )


def _vendored_toolchain(workspace: Path) -> None:
    """Composer and Bundler projects whose dependencies live beside the manifest."""
    _write(
        workspace / "composer.json",
        '{\n  "name": "fixture/app",\n  "require": {},\n'
        '  "scripts": {\n    "test": "phpunit",\n    "lint": "php-cs-fixer fix --dry-run",\n'
        '    "deps": "composer install --no-scripts",\n    "uninstall": "phpunit"\n  }\n}\n',
    )
    _write(workspace / "composer.lock", '{\n  "packages": [],\n  "packages-dev": []\n}\n')
    _write(workspace / "vendor" / "autoload.php", "<?php\n")
    _write(workspace / "vendor" / "bin" / "phpunit", "#!/bin/sh\nexit 0\n")
    (workspace / "vendor" / "bin" / "phpunit").chmod(0o755)
    _write(workspace / "Gemfile", 'source "https://rubygems.invalid"\n\ngem "rspec"\n')
    _write(
        workspace / "Gemfile.lock",
        "GEM\n  remote: https://rubygems.invalid/\n  specs:\n\nDEPENDENCIES\n  rspec\n\nBUNDLED WITH\n   2.5.9\n",
    )
    # `bundle exec` only reads the workspace when the bundle is installed into
    # it; the fixture's `.bundle/config` is what points Bundler there.
    _write(workspace / ".bundle" / "config", '---\nBUNDLE_PATH: "vendor/bundle"\n')
    _write(workspace / "vendor" / "bundle" / "ruby" / "3.3.0" / "bin" / "rspec", "#!/bin/sh\nexit 0\n")
    (workspace / "vendor" / "bundle" / "ruby" / "3.3.0" / "bin" / "rspec").chmod(0o755)


def _bun_lockfile(project: Path, packages: dict[str, str]) -> None:
    """A text ``bun.lock`` pinning registry packages, as ``bun install`` writes it."""
    manifest = {"devDependencies": {name: f"^{version}" for name, version in packages.items()}}
    locked = {name: [f"{name}@{version}", "", {}, "sha512-fixture"] for name, version in packages.items()}
    lockfile = {"lockfileVersion": 1, "workspaces": {"": manifest}, "packages": locked}
    _write(project / "bun.lock", json.dumps(lockfile, indent=2) + "\n")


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
        (cargo, ("uv", "fd")),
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


def _application_database(path: Path) -> None:
    """A real SQLite file, because an agent's `.tables` and `.schema` run against one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    try:
        connection.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL)")
        connection.execute("CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL)")
        connection.commit()
    finally:
        connection.close()


# The second release of the type checker a monorepo's other workspace is held
# back on. One `pnpm-lock.yaml` serves the whole tree, so its `packages` block
# names both, and only the `importers` block says which one each workspace runs.
_PNPM_LEGACY_TYPESCRIPT = "5.4.5"


def pnpm_monorepo(root: Path) -> None:
    """A pnpm workspace root whose lockfile carries a second workspace's own release.

    This is the ordinary shape of any monorepo that has not finished a version
    bump: the root runs the current type checker, a package somewhere under it
    is still on the previous one, and the single lockfile lists both. Reading
    `packages` alone leaves two candidates and no answer about what `npx tsc`
    would run here, which is what turned a type check into an approval prompt.
    """

    version = _NODE_TOOLS["typescript"][0]
    manifest = {
        "private": True,
        "scripts": {"typecheck": "tsc --noEmit"},
        "devDependencies": {"typescript": f"^{version}"},
    }
    _write(root / "package.json", json.dumps(manifest) + "\n")
    _write(root / "pnpm-workspace.yaml", "packages:\n  - packages/*\n")
    _write(root / "tsconfig.json", json.dumps({"compilerOptions": {"strict": True}}) + "\n")
    _write(root / "src" / "index.ts", "export const ready = true;\n")
    legacy = {"name": "@acme/legacy", "devDependencies": {"typescript": f"~{_PNPM_LEGACY_TYPESCRIPT}"}}
    _write(root / "packages" / "legacy" / "package.json", json.dumps(legacy) + "\n")
    _write(root / "pnpm-lock.yaml", _pnpm_monorepo_lockfile(version))
    _node_package(root, "typescript", version, ("tsc",))


def workspace_base_monorepo(root: Path) -> None:
    """A workspace whose packages keep their type-check settings in a shared base.

    This is the layout nearly every monorepo converges on: one
    `tsconfig.base.json` at the checkout root, and a package whose own config
    extends it and declares `"noEmit": true` beside the override it needs. The
    type check runs from the package directory, so the answer about emitting
    lives one directory above the run, which is the shape that turned an
    ordinary type check into an approval prompt.
    """

    version = _NODE_TOOLS["typescript"][0]
    manifest = {
        "private": True,
        "workspaces": ["packages/*"],
        "devDependencies": {"typescript": f"^{version}"},
    }
    _write(root / "package.json", json.dumps(manifest) + "\n")
    base = {"compilerOptions": {"strict": True, "skipLibCheck": True, "module": "esnext"}}
    _write(root / "tsconfig.base.json", json.dumps(base) + "\n")
    package = root / "packages" / "app"
    project = {
        "extends": "../../tsconfig.base.json",
        "compilerOptions": {"noEmit": True},
        "include": ["src/**/*.ts"],
    }
    _write(package / "tsconfig.json", json.dumps(project) + "\n")
    _write(package / "src" / "index.ts", "export const ready = true;\n")
    # The control for the same layout: a second base that turns on
    # `incremental`, and a package that extends it. tsc then writes a
    # build-info file beside the project whatever the package says about
    # emitting, so reading the chain across the checkout root has to keep that
    # run's review rather than admit it with the no-emit one.
    incremental = {"compilerOptions": {"strict": True, "incremental": True}}
    _write(root / "tsconfig.incremental.json", json.dumps(incremental) + "\n")
    tool = root / "packages" / "tool"
    tool_project = {
        "extends": "../../tsconfig.incremental.json",
        "compilerOptions": {"noEmit": True},
        "include": ["src/**/*.ts"],
    }
    _write(tool / "tsconfig.json", json.dumps(tool_project) + "\n")
    _write(tool / "src" / "index.ts", "export const ready = true;\n")
    _node_package(root, "typescript", version, ("tsc",))


def _pnpm_monorepo_lockfile(version: str) -> str:
    """The lockfile pnpm writes for that tree: an importer each, both releases listed once."""
    legacy = _PNPM_LEGACY_TYPESCRIPT
    return (
        "lockfileVersion: '9.0'\n"
        "\n"
        "settings:\n"
        "  autoInstallPeers: true\n"
        "  excludeLinksFromLockfile: false\n"
        "\n"
        "importers:\n"
        "\n"
        "  .:\n"
        "    devDependencies:\n"
        "      typescript:\n"
        f"        specifier: ^{version}\n"
        f"        version: {version}\n"
        "\n"
        "  packages/legacy:\n"
        "    devDependencies:\n"
        "      typescript:\n"
        f"        specifier: ~{legacy}\n"
        f"        version: {legacy}\n"
        "\n"
        "packages:\n"
        "\n"
        f"  typescript@{legacy}:\n"
        "    resolution: {integrity: sha512-fixture}\n"
        "    engines: {node: '>=14.17'}\n"
        "    hasBin: true\n"
        "\n"
        f"  typescript@{version}:\n"
        "    resolution: {integrity: sha512-fixture}\n"
        "    engines: {node: '>=14.17'}\n"
        "    hasBin: true\n"
    )
