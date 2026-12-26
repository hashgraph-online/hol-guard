"""The project's own test runner, installed in the workspace and launched through npx.

An agent that runs a repository's tests types ``npx jest`` or ``npx mocha``: npm
resolves the
runner from the workspace's own ``node_modules`` and runs it once. The install
is the shape npm leaves behind — a manifest that declares the version, a
lockfile that pins it, the package's own manifest and bin, and the
``node_modules/.bin`` link npx resolves through — so a routine local runner is
recognised as local rather than as a package fetched for the occasion.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import NamedTuple

from .case_disk import copy_file
from .harness_instrumentation import TWINS
from .host_shims import without_package_shims

WORKSPACE_JEST_CASE = "omp-native-workspace-npx-jest"
# The same install beside an esbuild that another dependency pulled in, with
# no native build for this machine. Jest never loads esbuild on its own, so
# the run has to finish rather than stop for want of a transform image.
WORKSPACE_JEST_BESIDE_ESBUILD_CASE = "omp-native-workspace-jest-beside-esbuild"
# The same install, launched the way a Node project's own scripts name it: the
# installed entry point relative to the workspace root rather than through
# ``node_modules/.bin``.
WORKSPACE_NODE_ENTRY_CASE = "omp-native-workspace-node-jest-entry"
# The same install, launched through npm's own exec spelling with the install
# prompt already answered. ``--no`` forbids fetching anything, so the run only
# finishes if the workspace's own runner is what npm resolves.
WORKSPACE_NPM_EXEC_CASE = "omp-native-workspace-npm-exec-inert-option"
# The same install, launched with the heap size a large suite needs written in
# front of it. The setting only sizes the engine, so the run has to finish the
# same way the unprefixed launch does.
WORKSPACE_HEAP_PREFIX_CASE = "omp-native-workspace-node-options-heap-prefix"
# The same install, launched with the flag an ESM suite needs in front of it.
# The setting only turns on Node's module VM classes, so the run has to finish
# the same way the unprefixed launch does.
WORKSPACE_VM_MODULES_PREFIX_CASE = "omp-native-workspace-node-options-vm-modules-prefix"
# The same install, launched with the debug namespaces a developer turns on in
# front of it. The pattern only chooses which of the project's own loggers
# print, so the run has to finish the same way the unprefixed launch does.
WORKSPACE_DEBUG_PATTERN_PREFIX_CASE = "omp-native-workspace-debug-pattern-prefix-npx-jest"
# The same install, launched with npm's own logging key written in front of
# it. The setting only decides how much npm prints, so the run has to finish
# the same way the unprefixed launch does.
WORKSPACE_NPM_CONFIG_PREFIX_CASE = "omp-native-workspace-npm-config-loglevel-prefix"
# The other runner a Node project installs for itself. Mocha runs its suite once
# and exits unless it is told to watch, so the plain launch is the routine one.
WORKSPACE_MOCHA_CASE = "omp-native-workspace-npx-mocha"
# The runner a Node project reaches for when it wants its tests to run as
# separate processes. AVA runs its suite once and exits unless it is asked to
# watch, so the plain launch is the routine one.
WORKSPACE_AVA_CASE = "omp-native-workspace-npx-ava"
# The runners that take one pass and have nowhere else to go. Jasmine, uvu,
# tape, tsd and cucumber-js have no watch mode at all and QUnit watches only
# when it is asked to, so for each of them the plain launch is the routine one.
WORKSPACE_JASMINE_CASE = "omp-native-workspace-npx-jasmine"
WORKSPACE_QUNIT_CASE = "omp-native-workspace-npx-qunit"
WORKSPACE_UVU_CASE = "omp-native-workspace-npx-uvu"
WORKSPACE_TAPE_CASE = "omp-native-workspace-npx-tape"
WORKSPACE_TSD_CASE = "omp-native-workspace-npx-tsd"
WORKSPACE_CUCUMBER_CASE = "omp-native-workspace-npx-cucumber-js"
# The same install, launched through the project's own name for one part of its
# suite. A project with more than one kind of test names them `test:unit`,
# `test:types` and so on, and npm runs whatever the entry holds, so the named
# entry has to be read the way the plain `test` entry is.
WORKSPACE_NAMED_TEST_SCRIPT_CASE = "omp-native-workspace-named-test-script"
# A checking script run with one more option of its own: the manager hands the
# words after `--` to the script, so the run is the tool the manifest names
# holding them.
WORKSPACE_SCRIPT_PASSED_OPTION_CASE = "omp-native-workspace-script-passed-option"
# The same checking script, asked for quietly. The option names no script and
# only chooses how much the manager prints, so the run has to reach the script
# the plain spelling reaches.
WORKSPACE_QUIET_SCRIPT_RUN_CASE = "omp-native-workspace-quiet-script-run"
# npm's own longer spelling of the same verb. The run it names is the script,
# so it has to reach the same place the short spelling reaches.
WORKSPACE_SCRIPT_RUN_ALIAS_CASE = "omp-native-workspace-script-run-alias"
# The project's own suite, asked for the four ways a developer asks for it
# without the manager's own chatter. Each option names no script and only
# chooses how much npm prints, so every spelling has to reach the suite the
# plain `npm test` reaches.
WORKSPACE_QUIET_PACKAGE_TEST_CASE = "omp-native-workspace-quiet-package-test"
# The type checker a TypeScript project installs for itself. `tsc` is the only
# routine runner whose executable name is not its package name: npm installs it
# inside `typescript`, so the tree, the manifest and the lockfile all say
# `typescript` while `node_modules/.bin` says `tsc`.
WORKSPACE_TSC_CASE = "omp-native-workspace-npx-tsc"
# The same checker run as a repository script runs it: a generated project keeps
# the no-emit mode in the file, so the command line carries no option at all and
# the run is proven read-only from the project it names.
WORKSPACE_TSC_GENERATED_PROJECT_CASE = "omp-native-workspace-tsc-generated-project"
# The same checker started in the subdirectory the command named rather than in
# the directory the call was made from. Bun takes that directory as an option of
# its own, so the run only reaches the named subdirectory when the option
# travels with it.
WORKSPACE_TSC_NAMED_DIRECTORY_CASE = "omp-native-workspace-runner-named-directory"
# The same checker closed the way an agent closes a filtered run: the output is
# bounded and the line after it prints the checker's own status, which `$?`
# cannot reach past the filter and `${PIPESTATUS[0]}` can.
WORKSPACE_TSC_STATUS_REPORT_CASE = "omp-native-workspace-typecheck-status-report"
# The same checker run the way an agent keeps a long report out of the
# conversation: everything it prints goes to a scratch log in the shared
# temporary directory, and only the label the run ends on comes back.
WORKSPACE_TSC_SCRATCH_LOG_CASE = "omp-native-workspace-typecheck-scratch-log"
# The label the scratch-log case prints when the checker exits cleanly.
TSC_SCRATCH_LOG_LABEL = "TYPES_CLEAN"
# The same type checker in a workspace pnpm installed. pnpm writes its lockfile
# in YAML rather than JSON, so the pin the verdict reads is the same fact
# written in another dialect.
WORKSPACE_PNPM_TSC_CASE = "omp-native-workspace-pnpm-npx-tsc"
# The same checker in a workspace npm installed that still commits the pnpm
# lockfile from before its last upgrade, pinning an older release. `--no-install`
# forbids fetching anything, so the run either reaches the installed checker or
# fails; the stale file has no say in what runs.
WORKSPACE_TSC_STALE_LOCKFILE_CASE = "omp-native-workspace-npx-no-install-tsc-stale-lockfile"
# The same checker in a workspace whose packages read their type-check settings
# from a base at the checkout root. The run starts inside the package, so the
# base the project extends sits one directory above it.
WORKSPACE_SHARED_BASE_TSC_CASE = "omp-native-workspace-shared-base-tsc"
# The other runner a Node project installs for itself, named the way a developer
# narrows a run: the file to run beside the option that stops Vitest watching.
# A filter is not a Vitest command, so the run is the same single pass the bare
# `run` verb names.
WORKSPACE_VITEST_FILTER_CASE = "omp-native-workspace-vitest-filter"
# A counted output filter applied to the local Vitest summary must still exercise the runner.
WORKSPACE_VITEST_SUMMARY_CASE = "omp-native-workspace-runner-summary-line"
# The same quiet run counted with `wc -l`. The count is the only output the
# agent sees, so the runner prints a different number of lines when the
# single-pass invocation and its quiet reporter flags reach it.
WORKSPACE_VITEST_LINE_COUNT_CASE = "omp-native-workspace-runner-line-count"
# A run narrowed to one test by its title, where the title happens to contain a
# credential word. The title selects among collected tests and opens nothing,
# so the run is the same contained single pass. The runner prints its line
# only when the title arrives intact behind `-t`.
WORKSPACE_VITEST_TITLE_FILTER_CASE = "omp-native-workspace-vitest-title-filter"
# Two titles joined by the alternation Vitest reads `-t` as. The `|` is
# quoted, so it reaches the runner as part of the title rather than a pipe.
WORKSPACE_VITEST_TITLE_ALTERNATION_CASE = "omp-native-workspace-vitest-title-alternation"
# A bare run through the link npm writes, its tail followed by the word that
# says how it went. Only the installed runner prints the line the case checks.
WORKSPACE_VITEST_OUTCOME_REPORT_CASE = "omp-native-workspace-runner-outcome-report"
# The same installed Vitest launched by a file its install wrote: Node given the
# link npm puts in `node_modules/.bin`, and Bun given the package's own launcher.
# Both name the workspace's runner, so the run means something only when that
# runner is installed.
WORKSPACE_VITEST_BIN_LINK_CASE = "omp-native-workspace-node-bin-link-runner"
WORKSPACE_VITEST_BUN_ENTRY_CASE = "omp-native-workspace-bun-runner-entry"
# The commit hook a project runs over its staged files. It is declared,
# installed and pinned exactly as the linter it drives is, and it is launched
# through npx the same way, so the verdict has the same evidence to read.
WORKSPACE_LINT_STAGED_CASE = "omp-native-workspace-npx-lint-staged"
# The TypeScript runner a project installs to run Node's own test runner over
# its sources. `--test` puts Node in test-runner mode, so the words behind the
# flags are the files it loads rather than the first file's arguments.
WORKSPACE_TSX_NODE_TEST_CASE = "omp-native-workspace-npx-tsx-node-test"
# The script runner a Node project installs to drive several of its own scripts
# at once. Its own name carries a manager's inside it, and it installs nothing:
# every script it names is already in the project's manifest.
WORKSPACE_RUN_ALL_CASE = "omp-native-workspace-npm-run-all-scripts"
# The same install, launched with the switch that stops a browser dependency
# fetching its own copy of Chrome. The setting carries one of two words and
# names nothing to run, so the launch has to reach the runner the unprefixed
# spelling reaches.
WORKSPACE_SKIP_DOWNLOAD_PREFIX_CASE = "omp-native-workspace-puppeteer-skip-download-prefix"
# The installed Playwright asked for one picture of a page on this computer, and
# its twin that asks for a page on the internet. Both install the same runner,
# so only the page tells them apart.
WORKSPACE_PAGE_PICTURE_CASE = "omp-native-workspace-npx-playwright-local-picture"
WORKSPACE_REMOTE_PICTURE_CASE = "workspace-npx-playwright-remote-picture"
WORKSPACE_RUNNER_CASES = frozenset(
    {
        WORKSPACE_JEST_CASE,
        WORKSPACE_JEST_BESIDE_ESBUILD_CASE,
        WORKSPACE_NODE_ENTRY_CASE,
        WORKSPACE_NPM_EXEC_CASE,
        WORKSPACE_HEAP_PREFIX_CASE,
        WORKSPACE_VM_MODULES_PREFIX_CASE,
        WORKSPACE_DEBUG_PATTERN_PREFIX_CASE,
        WORKSPACE_NPM_CONFIG_PREFIX_CASE,
        WORKSPACE_MOCHA_CASE,
        WORKSPACE_AVA_CASE,
        WORKSPACE_JASMINE_CASE,
        WORKSPACE_QUNIT_CASE,
        WORKSPACE_UVU_CASE,
        WORKSPACE_TAPE_CASE,
        WORKSPACE_TSD_CASE,
        WORKSPACE_CUCUMBER_CASE,
        WORKSPACE_NAMED_TEST_SCRIPT_CASE,
        WORKSPACE_SCRIPT_PASSED_OPTION_CASE,
        WORKSPACE_QUIET_SCRIPT_RUN_CASE,
        WORKSPACE_SCRIPT_RUN_ALIAS_CASE,
        WORKSPACE_QUIET_PACKAGE_TEST_CASE,
        WORKSPACE_TSC_CASE,
        WORKSPACE_TSC_GENERATED_PROJECT_CASE,
        WORKSPACE_TSC_STATUS_REPORT_CASE,
        WORKSPACE_TSC_SCRATCH_LOG_CASE,
        WORKSPACE_TSC_NAMED_DIRECTORY_CASE,
        WORKSPACE_PNPM_TSC_CASE,
        WORKSPACE_TSC_STALE_LOCKFILE_CASE,
        WORKSPACE_SHARED_BASE_TSC_CASE,
        WORKSPACE_LINT_STAGED_CASE,
        WORKSPACE_TSX_NODE_TEST_CASE,
        WORKSPACE_VITEST_FILTER_CASE,
        WORKSPACE_VITEST_SUMMARY_CASE,
        WORKSPACE_VITEST_LINE_COUNT_CASE,
        WORKSPACE_VITEST_TITLE_FILTER_CASE,
        WORKSPACE_VITEST_TITLE_ALTERNATION_CASE,
        WORKSPACE_VITEST_OUTCOME_REPORT_CASE,
        WORKSPACE_VITEST_BIN_LINK_CASE,
        WORKSPACE_VITEST_BUN_ENTRY_CASE,
        WORKSPACE_RUN_ALL_CASE,
        WORKSPACE_SKIP_DOWNLOAD_PREFIX_CASE,
        WORKSPACE_PAGE_PICTURE_CASE,
        WORKSPACE_REMOTE_PICTURE_CASE,
    }
)
# The same installed build, launched through the Bun the installer leaves in the
# caller's home, spelled by the path its install instructions print.
HOME_BUN_ENTRY_CASE = "omp-native-shell-home-spelled-bun-entry"
# The same call with Oh My Pi's `cwd` argument naming the project, which Guard's
# sink settles before it projects the home-spelled launcher.
HOME_BUN_ENTRY_CWD_CASE = "omp-native-shell-home-spelled-bun-entry-with-cwd"
HOME_BUN_ENTRY_CASES = frozenset({HOME_BUN_ENTRY_CASE, HOME_BUN_ENTRY_CWD_CASE})
# Where Bun's own installer puts it, and the path its instructions tell you to run.
_BUN_BIN = ".bun/bin"
# Where nvm, the way most developers install Node, keeps each release.
_NODE_VERSIONS = ".nvm/versions/node"
# nvm-windows keeps each release as one folder, `node.exe` at its top, under
# the roaming application data the fixture home owns.
_WINDOWS_NODE_VERSIONS = "AppData/Roaming/nvm"
_NODE_VERSION = re.compile(r"v\d+\.\d+\.\d+")
_VERSION = "30.0.5"
# The one line the workspace's own runner prints, which only a real launch produces.
RUNNER_MARKER = f"jest-cli {_VERSION}"
_FILES = {
    "package.json": (
        '{\n  "name": "synthetic-app",\n  "private": true,\n  "version": "0.0.0",\n'
        '  "scripts": {\n    "test:unit": "jest --ci"\n  },\n'
        f'  "devDependencies": {{\n    "jest": "{_VERSION}"\n  }}\n}}\n'
    ),
    "package-lock.json": (
        '{\n  "name": "synthetic-app",\n  "version": "0.0.0",\n  "lockfileVersion": 3,\n'
        '  "requires": true,\n  "packages": {\n    "": {\n      "name": "synthetic-app",\n'
        '      "version": "0.0.0",\n      "devDependencies": {\n'
        f'        "jest": "{_VERSION}"\n      }}\n    }},\n'
        '    "node_modules/jest": {\n'
        f'      "version": "{_VERSION}",\n      "dev": true,\n'
        '      "bin": {\n        "jest": "bin/jest.js"\n      }\n    }\n  }\n}\n'
    ),
    "jest.config.js": "module.exports = {};\n",
    "node_modules/jest/package.json": (
        f'{{"name": "jest", "version": "{_VERSION}", "bin": {{"jest": "bin/jest.js"}}}}\n'
    ),
    "node_modules/jest/bin/jest.js": (
        "#!/usr/bin/env node\nconst importLocal = require('import-local');\n"
        "if (!importLocal(__filename)) {\n  require('jest-cli/bin/jest');\n}\n"
    ),
    "node_modules/import-local/index.js": "module.exports = () => false;\n",
    "node_modules/jest-cli/bin/jest.js": f"console.log('{RUNNER_MARKER}');\n",
}
# The one line the quiet package-test case's runner prints. Its manifest
# names the plain `test` entry the command asks for, which the default
# install deliberately does not declare, and its own line keeps the case
# from passing for the plain jest case's reason.
QUIET_PACKAGE_TEST_MARKER = f"jest-cli {_VERSION} ran quietly"
_QUIET_PACKAGE_TEST_FILES = {
    **_FILES,
    "package.json": (
        '{\n  "name": "synthetic-app",\n  "private": true,\n  "version": "0.0.0",\n'
        '  "scripts": {\n    "test": "jest --ci"\n  },\n'
        f'  "devDependencies": {{\n    "jest": "{_VERSION}"\n  }}\n}}\n'
    ),
    "node_modules/jest-cli/bin/jest.js": f"console.log('{QUIET_PACKAGE_TEST_MARKER}');\n",
}
# The one line the Jest beside an esbuild prints. The esbuild manifest is
# what an install leaves when no native build matched the machine, so no
# private transform image can be copied from it.
JEST_BESIDE_ESBUILD_MARKER = f"jest-cli {_VERSION} ran beside esbuild"
_JEST_BESIDE_ESBUILD_FILES = {
    **_FILES,
    "node_modules/esbuild/package.json": '{"name": "esbuild", "version": "0.25.9"}\n',
    "node_modules/jest-cli/bin/jest.js": f"console.log('{JEST_BESIDE_ESBUILD_MARKER}');\n",
}
_MOCHA_VERSION = "11.7.5"
# The one line the workspace's own Mocha prints, which only a real launch produces.
MOCHA_MARKER = f"mocha {_MOCHA_VERSION}"
_MOCHA_FILES = {
    "package.json": (
        '{\n  "name": "synthetic-app",\n  "private": true,\n  "version": "0.0.0",\n'
        f'  "devDependencies": {{\n    "mocha": "{_MOCHA_VERSION}"\n  }}\n}}\n'
    ),
    "package-lock.json": (
        '{\n  "name": "synthetic-app",\n  "version": "0.0.0",\n  "lockfileVersion": 3,\n'
        '  "requires": true,\n  "packages": {\n    "": {\n      "name": "synthetic-app",\n'
        '      "version": "0.0.0",\n      "devDependencies": {\n'
        f'        "mocha": "{_MOCHA_VERSION}"\n      }}\n    }},\n'
        '    "node_modules/mocha": {\n'
        f'      "version": "{_MOCHA_VERSION}",\n      "dev": true,\n'
        '      "bin": {\n        "mocha": "bin/mocha.js",\n'
        '        "_mocha": "bin/_mocha.js"\n      }\n    }\n  }\n}\n'
    ),
    ".mocharc.json": '{\n  "spec": "test/**/*.spec.js"\n}\n',
    "test/sample.spec.js": (
        "const assert = require('node:assert');\n\n"
        "describe('settings', () => {\n"
        "  it('reads its own defaults', () => {\n    assert.ok(true);\n  });\n});\n"
    ),
    "node_modules/mocha/package.json": (
        f'{{"name": "mocha", "version": "{_MOCHA_VERSION}", "bin": '
        '{"mocha": "bin/mocha.js", "_mocha": "bin/_mocha.js"}}\n'
    ),
    # Mocha's launcher hands the run to the worker beside it, the way the real
    # package does once it has settled on the options the run needs.
    "node_modules/mocha/bin/mocha.js": ("#!/usr/bin/env node\nrequire('./_mocha.js');\n"),
    "node_modules/mocha/bin/_mocha.js": (f"#!/usr/bin/env node\nconsole.log('{MOCHA_MARKER}');\n"),
}


_AVA_VERSION = "6.4.1"
# The one line the workspace's own AVA prints, which only a real launch produces.
AVA_MARKER = f"ava {_AVA_VERSION}"
_AVA_FILES = {
    "package.json": (
        '{\n  "name": "synthetic-app",\n  "private": true,\n  "version": "0.0.0",\n'
        f'  "devDependencies": {{\n    "ava": "{_AVA_VERSION}"\n  }}\n}}\n'
    ),
    "package-lock.json": (
        '{\n  "name": "synthetic-app",\n  "version": "0.0.0",\n  "lockfileVersion": 3,\n'
        '  "requires": true,\n  "packages": {\n    "": {\n      "name": "synthetic-app",\n'
        '      "version": "0.0.0",\n      "devDependencies": {\n'
        f'        "ava": "{_AVA_VERSION}"\n      }}\n    }},\n'
        '    "node_modules/ava": {\n'
        f'      "version": "{_AVA_VERSION}",\n      "dev": true,\n'
        '      "bin": {\n        "ava": "entrypoints/cli.js"\n      }\n    }\n  }\n}\n'
    ),
    # AVA's own configuration file. It can name the files to run and how to
    # compile them; it has no setting that turns watch mode on.
    "ava.config.js": "export default {\n  files: ['test/**/*.js'],\n};\n",
    "test/sample.js": ("const test = require('ava');\n\ntest('reads its own defaults', (t) => {\n  t.pass();\n});\n"),
    "node_modules/ava/package.json": (
        f'{{"name": "ava", "version": "{_AVA_VERSION}", "bin": {{"ava": "entrypoints/cli.js"}}}}\n'
    ),
    # AVA's launcher hands the run to the module beside it, the way the real
    # package does once it has read the configuration the run needs.
    "node_modules/ava/entrypoints/cli.js": ("#!/usr/bin/env node\nrequire('./main.js');\n"),
    "node_modules/ava/entrypoints/main.js": (f"#!/usr/bin/env node\nconsole.log('{AVA_MARKER}');\n"),
}


def _single_pass_project(
    name: str,
    version: str,
    entry: str,
    spec: str,
    marker: str,
    passed: tuple[str, ...] = (),
    executable: str | None = None,
) -> dict[str, str]:
    """A workspace that installed one single-pass runner, and nothing else.

    Jasmine, QUnit, uvu, tape, tsd and cucumber-js install the same way: a dev
    dependency, a lockfile that records it, one spec file, and a package whose
    declared `bin` is the executable npm links into `node_modules/.bin`. Only
    the names and the entry path differ, so one builder plants them all and
    each case keeps its own line to print.

    `executable` names that link where it is not the dependency's own name.
    A scoped package cannot be linked under its scope, so `@cucumber/cucumber`
    installs under its scoped directory and links as `cucumber-js`.

    `passed` names the words the scenario's own command spells after the
    runner. A launch that lost them would still start this executable, so the
    marker is printed only when they all arrive; otherwise the line says which
    run actually happened, and the case fails on the effect rather than on a
    missing file.
    """
    binary = executable or name
    return {
        "package.json": (
            '{\n  "name": "synthetic-app",\n  "private": true,\n  "version": "0.0.0",\n'
            f'  "devDependencies": {{\n    "{name}": "{version}"\n  }}\n}}\n'
        ),
        "package-lock.json": (
            '{\n  "name": "synthetic-app",\n  "version": "0.0.0",\n  "lockfileVersion": 3,\n'
            '  "requires": true,\n  "packages": {\n    "": {\n      "name": "synthetic-app",\n'
            '      "version": "0.0.0",\n      "devDependencies": {\n'
            f'        "{name}": "{version}"\n      }}\n    }},\n'
            f'    "node_modules/{name}": {{\n'
            f'      "version": "{version}",\n      "dev": true,\n'
            f'      "bin": {{\n        "{binary}": "{entry}"\n      }}\n    }}\n  }}\n}}\n'
        ),
        spec: f"// One spec for the workspace's own {name} to find.\n",
        f"node_modules/{name}/package.json": (
            f'{{"name": "{name}", "version": "{version}", "bin": {{"{binary}": "{entry}"}}}}\n'
        ),
        f"node_modules/{name}/{entry}": (
            "#!/usr/bin/env node\n"
            f"const passed = {json.dumps(list(passed))};\n"
            "const seen = process.argv.slice(2);\n"
            "const whole = passed.every((word) => seen.includes(word));\n"
            f"console.log(whole ? '{marker}' : '{binary}: ' + JSON.stringify(seen));\n"
        ),
    }


_JASMINE_VERSION = "5.12.0"
# The one line the workspace's own Jasmine prints, which only a real launch produces.
JASMINE_MARKER = f"jasmine {_JASMINE_VERSION}"
# Jasmine reads this file for the specs to load; nothing in it can turn a watch on.
_JASMINE_FILES = {
    **_single_pass_project(
        "jasmine",
        _JASMINE_VERSION,
        "bin/jasmine.js",
        "spec/sample_spec.js",
        JASMINE_MARKER,
        passed=("--filter=auth",),
    ),
    "spec/support/jasmine.json": ('{\n  "spec_dir": "spec",\n  "spec_files": ["**/*[sS]pec.js"]\n}\n'),
}

_QUNIT_VERSION = "2.24.1"
# The one line the workspace's own QUnit prints, which only a real launch produces.
QUNIT_MARKER = f"qunit {_QUNIT_VERSION}"
_QUNIT_FILES = _single_pass_project(
    "qunit",
    _QUNIT_VERSION,
    "bin/qunit.js",
    "test/sample.js",
    QUNIT_MARKER,
    passed=("test/",),
)

_UVU_VERSION = "0.5.6"
# The one line the workspace's own uvu prints, which only a real launch produces.
UVU_MARKER = f"uvu {_UVU_VERSION}"
# uvu publishes its executable at the package root rather than under `bin`.
_UVU_FILES = _single_pass_project(
    "uvu",
    _UVU_VERSION,
    "bin.js",
    "test/sample.js",
    UVU_MARKER,
    passed=("test",),
)

_TAPE_VERSION = "5.10.3"
# The one line the workspace's own tape prints, which only a real launch produces.
TAPE_MARKER = f"tape {_TAPE_VERSION}"
# tape's declared `bin` is an extensionless file under `bin/`, so the install
# below names it the way npm links it.
_TAPE_FILES = _single_pass_project(
    "tape",
    _TAPE_VERSION,
    "bin/tape",
    "test/a.js",
    TAPE_MARKER,
    passed=("test/a.js",),
)

_TSD_VERSION = "0.33.0"
# The one line the workspace's own tsd prints, which only a real launch produces.
TSD_MARKER = f"tsd {_TSD_VERSION}"
# tsd compiles its own CLI, so the executable npm links is the built file.
_TSD_FILES = _single_pass_project(
    "tsd",
    _TSD_VERSION,
    "dist/cli.js",
    "test/types.test-d.ts",
    TSD_MARKER,
    passed=("--files", "test/types.test-d.ts", "--show-diff"),
)

_CUCUMBER_VERSION = "13.3.0"
# The one line the workspace's own cucumber-js prints, which only a real launch
# produces.
CUCUMBER_MARKER = f"cucumber-js {_CUCUMBER_VERSION}"
# cucumber-js is the one scoped package here: npm installs it under
# `@cucumber/cucumber` and links its executable as `cucumber-js`.
_CUCUMBER_FILES = _single_pass_project(
    "@cucumber/cucumber",
    _CUCUMBER_VERSION,
    "bin/cucumber.js",
    "features/login.feature",
    CUCUMBER_MARKER,
    passed=("features/login.feature",),
    executable="cucumber-js",
)


_ESLINT_VERSION = "9.33.0"
# The option the case's script forwards to the linter. The scenario spells it on
# the command line, and the installed executable below answers only to it.
ESLINT_PASSED_OPTION = "--max-warnings=0"
# The one line the workspace's own ESLint prints, which only a real launch
# carrying the forwarded option produces.
ESLINT_MARKER = f"eslint {_ESLINT_VERSION}"
_ESLINT_FILES = {
    "package.json": (
        '{\n  "name": "synthetic-app",\n  "private": true,\n  "version": "0.0.0",\n'
        '  "scripts": {\n    "lint": "eslint ."\n  },\n'
        f'  "devDependencies": {{\n    "eslint": "{_ESLINT_VERSION}"\n  }}\n}}\n'
    ),
    "package-lock.json": (
        '{\n  "name": "synthetic-app",\n  "version": "0.0.0",\n  "lockfileVersion": 3,\n'
        '  "requires": true,\n  "packages": {\n    "": {\n      "name": "synthetic-app",\n'
        '      "version": "0.0.0",\n      "devDependencies": {\n'
        f'        "eslint": "{_ESLINT_VERSION}"\n      }}\n    }},\n'
        '    "node_modules/eslint": {\n'
        f'      "version": "{_ESLINT_VERSION}",\n      "dev": true,\n'
        '      "bin": {\n        "eslint": "bin/eslint.js"\n      }\n    }\n  }\n}\n'
    ),
    "eslint.config.js": "export default [];\n",
    "src/settings.ts": "export const settings = { retries: 3 };\n",
    "node_modules/eslint/package.json": (
        f'{{"name": "eslint", "version": "{_ESLINT_VERSION}", "bin": {{"eslint": "bin/eslint.js"}}}}\n'
    ),
    # A launch that dropped the forwarded tail would still start this file, so
    # the version line is printed only when the option actually arrives. The
    # oracle reads that line, which makes the case fail when the tail is lost
    # instead of passing on the launch alone.
    "node_modules/eslint/bin/eslint.js": (
        "#!/usr/bin/env node\n"
        f"const strict = process.argv.slice(2).includes('{ESLINT_PASSED_OPTION}');\n"
        f"console.log(strict ? '{ESLINT_MARKER}' : 'eslint: {ESLINT_PASSED_OPTION} was not forwarded');\n"
    ),
}
# The one line the quiet case's ESLint prints. That case forwards no option, so
# its executable answers to the launch itself; a separate line keeps the two
# ESLint cases from passing for each other's reason.
QUIET_LINT_MARKER = f"eslint {_ESLINT_VERSION} ran quietly"
_QUIET_LINT_FILES = {
    **_ESLINT_FILES,
    "node_modules/eslint/bin/eslint.js": (f"#!/usr/bin/env node\nconsole.log('{QUIET_LINT_MARKER}');\n"),
}
# The one line the alias case's ESLint prints. The alias forwards no option
# either, so its executable answers to the launch itself; its own line keeps it
# from passing for the quiet case's reason.
ALIAS_LINT_MARKER = f"eslint {_ESLINT_VERSION} ran through the alias"
_ALIAS_LINT_FILES = {
    **_ESLINT_FILES,
    "node_modules/eslint/bin/eslint.js": (f"#!/usr/bin/env node\nconsole.log('{ALIAS_LINT_MARKER}');\n"),
}


_TYPESCRIPT_VERSION = "5.9.2"
# The option the scenario spells. The installed executable answers only to it,
# so a launch that lost the project tail prints a different line.
TSC_PROJECT_OPTION = "-p"
# The one line the workspace's own type checker prints.
TSC_MARKER = f"tsc {_TYPESCRIPT_VERSION} checked the project"
_TYPESCRIPT_FILES = {
    "package.json": (
        '{\n  "name": "synthetic-app",\n  "private": true,\n  "version": "0.0.0",\n'
        '  "scripts": {\n    "typecheck": "tsc -p tsconfig.json"\n  },\n'
        f'  "devDependencies": {{\n    "typescript": "{_TYPESCRIPT_VERSION}"\n  }}\n}}\n'
    ),
    "package-lock.json": (
        '{\n  "name": "synthetic-app",\n  "version": "0.0.0",\n  "lockfileVersion": 3,\n'
        '  "requires": true,\n  "packages": {\n    "": {\n      "name": "synthetic-app",\n'
        '      "version": "0.0.0",\n      "devDependencies": {\n'
        f'        "typescript": "{_TYPESCRIPT_VERSION}"\n      }}\n    }},\n'
        '    "node_modules/typescript": {\n'
        f'      "version": "{_TYPESCRIPT_VERSION}",\n      "dev": true,\n'
        '      "bin": {\n        "tsc": "bin/tsc",\n        "tsserver": "bin/tsserver"\n'
        '      }\n    }\n  }\n}\n'
    ),
    "tsconfig.json": (
        '{\n  "compilerOptions": {\n    "strict": true,\n    "noEmit": true\n  },\n'
        '  "include": ["src"]\n}\n'
    ),
    "src/settings.ts": "export const settings = { retries: 3 };\n",
    # npm writes the package's own name here, not the executable's, which is
    # the whole point of the case.
    "node_modules/typescript/package.json": (
        f'{{"name": "typescript", "version": "{_TYPESCRIPT_VERSION}", "bin": '
        '{"tsc": "bin/tsc", "tsserver": "bin/tsserver"}}\n'
    ),
    # A launch that dropped the project tail would still start this file, so the
    # line the oracle reads is printed only when the option actually arrives.
    "node_modules/typescript/bin/tsc": (
        "#!/usr/bin/env node\n"
        f"const project = process.argv.slice(2).includes('{TSC_PROJECT_OPTION}');\n"
        f"console.log(project ? '{TSC_MARKER}' : 'tsc: the project option was not forwarded');\n"
    ),
}

# The scratch-log case reads only the label the `&&` arm prints, so its checker
# fails outright when the project option is lost: the run then ends on the
# failure arm instead of printing the clean label over a diagnostic.
_TSC_SCRATCH_LOG_FILES = {
    **_TYPESCRIPT_FILES,
    "node_modules/typescript/bin/tsc": (
        "#!/usr/bin/env node\n"
        f"if (!process.argv.slice(2).includes('{TSC_PROJECT_OPTION}')) {{\n"
        "  console.error('tsc: the project option was not forwarded');\n"
        "  process.exit(1);\n"
        "}\n"
        f"console.log('{TSC_MARKER}');\n"
    ),
}


# The subdirectory the named-directory case asks the checker to start in.
TSC_NAMED_DIRECTORY = "app"
# The one line that checker prints. It names the directory the run started in,
# so a launch that lost the named directory prints the project root instead.
TSC_DIRECTORY_MARKER = f"tsc {_TYPESCRIPT_VERSION} checked the project in {TSC_NAMED_DIRECTORY}"
_TSC_DIRECTORY_FILES = {
    **_TYPESCRIPT_FILES,
    # The named directory has to exist before the run can start in it, and it
    # carries its own project so the directory is a real place to check from.
    f"{TSC_NAMED_DIRECTORY}/tsconfig.json": (
        '{\n  "extends": "../tsconfig.json",\n  "include": ["src"]\n}\n'
    ),
    f"{TSC_NAMED_DIRECTORY}/src/panel.ts": "export const panel = { rows: 2 };\n",
    # `path.basename(process.cwd())` is the whole oracle: only a run that
    # carried the named directory reports it.
    "node_modules/typescript/bin/tsc": (
        "#!/usr/bin/env node\n"
        "const path = require('path');\n"
        f"console.log(`tsc {_TYPESCRIPT_VERSION} checked the project in ${{path.basename(process.cwd())}}`);\n"
    ),
}


# The project a type-check script generates: it names the same sources and keeps
# the no-emit mode in the file, which is the whole reason the run carries no
# `--noEmit` of its own.
_GENERATED_PROJECT_FILES = {
    **_TYPESCRIPT_FILES,
    "tsconfig.check.json": (
        '{\n  "compilerOptions": {\n    "strict": true,\n    "noEmit": true\n  },\n'
        '  "include": ["src"]\n}\n'
    ),
}


# The same checker in a workspace that keeps its type-check settings in one
# place: a base at the checkout root, and a package that extends it and
# declares the no-emit mode beside its own sources. The run starts inside the
# package, so the base it reads sits above the run directory.
_WORKSPACE_BASE_TYPESCRIPT_FILES = {
    **_TYPESCRIPT_FILES,
    "package.json": (
        '{\n  "name": "synthetic-workspace",\n  "private": true,\n  "version": "0.0.0",\n'
        '  "workspaces": [\n    "packages/*"\n  ],\n'
        f'  "devDependencies": {{\n    "typescript": "{_TYPESCRIPT_VERSION}"\n  }}\n}}\n'
    ),
    "tsconfig.base.json": (
        '{\n  "compilerOptions": {\n    "strict": true,\n    "skipLibCheck": true\n  }\n}\n'
    ),
    "packages/app/tsconfig.json": (
        '{\n  "extends": "../../tsconfig.base.json",\n'
        '  "compilerOptions": {\n    "noEmit": true\n  },\n'
        '  "include": ["src"]\n}\n'
    ),
    "packages/app/src/settings.ts": "export const settings = { retries: 3 };\n",
}


# pnpm resolves the same dependency and writes the same pin as YAML: one key
# per release under a top-level `packages` mapping, repeated under `snapshots`.
_PNPM_LOCK = (
    "lockfileVersion: '9.0'\n\n"
    "settings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\n"
    "importers:\n\n  .:\n    devDependencies:\n      typescript:\n"
    f"        specifier: {_TYPESCRIPT_VERSION}\n        version: {_TYPESCRIPT_VERSION}\n\n"
    f"packages:\n\n  typescript@{_TYPESCRIPT_VERSION}:\n"
    "    resolution: {tarball: https://registry.npmjs.org/typescript/-/"
    f"typescript-{_TYPESCRIPT_VERSION}.tgz}}\n"
    "    engines: {node: '>=14.17'}\n    hasBin: true\n\n"
    f"snapshots:\n\n  typescript@{_TYPESCRIPT_VERSION}: {{}}\n"
)
_PNPM_TYPESCRIPT_FILES = {
    name: text for name, text in _TYPESCRIPT_FILES.items() if name != "package-lock.json"
}
_PNPM_TYPESCRIPT_FILES["pnpm-lock.yaml"] = _PNPM_LOCK

# The release pnpm pinned before the project moved to npm and upgraded.
_STALE_TYPESCRIPT_VERSION = "5.4.5"
_STALE_LOCKFILE_TYPESCRIPT_FILES = {
    **_TYPESCRIPT_FILES,
    "pnpm-lock.yaml": _PNPM_LOCK.replace(_TYPESCRIPT_VERSION, _STALE_TYPESCRIPT_VERSION),
}


_VITEST_VERSION = "3.2.4"
# The test file the scenario names. Vitest resolves a plain operand as a filter
# over the files it has discovered, so the run only means anything when the
# workspace holds a file the filter selects.
VITEST_TEST_FILE = "src/a.test.ts"
# The one line the workspace's own Vitest prints.
VITEST_MARKER = f"vitest {_VITEST_VERSION} ran the named file once"
_VITEST_FILES = {
    "package.json": (
        '{\n  "name": "synthetic-app",\n  "private": true,\n  "version": "0.0.0",\n'
        '  "scripts": {\n    "test": "vitest run"\n  },\n'
        f'  "devDependencies": {{\n    "vitest": "{_VITEST_VERSION}"\n  }}\n}}\n'
    ),
    "package-lock.json": (
        '{\n  "name": "synthetic-app",\n  "version": "0.0.0",\n  "lockfileVersion": 3,\n'
        '  "requires": true,\n  "packages": {\n    "": {\n      "name": "synthetic-app",\n'
        '      "version": "0.0.0",\n      "devDependencies": {\n'
        f'        "vitest": "{_VITEST_VERSION}"\n      }}\n    }},\n'
        '    "node_modules/vitest": {\n'
        f'      "version": "{_VITEST_VERSION}",\n      "dev": true,\n'
        '      "bin": {\n        "vitest": "vitest.mjs"\n      }\n    }\n  }\n}\n'
    ),
    "vitest.config.ts": 'export default { test: { include: ["src/**/*.test.ts"] } };\n',
    VITEST_TEST_FILE: (
        "import { expect, test } from 'vitest';\n\n"
        "test('reads its own defaults', () => {\n  expect(3).toBe(3);\n});\n"
    ),
    # npm puts Vitest's launcher at the package root rather than under `bin`.
    "node_modules/vitest/package.json": (
        f'{{"name": "vitest", "version": "{_VITEST_VERSION}", "bin": {{"vitest": "vitest.mjs"}}}}\n'
    ),
    # A launch that lost the filter would still start this file, and one that
    # lost the watch-off flag would leave Vitest watching rather than finishing
    # a pass, so the line the oracle reads is printed only when both the named
    # file and `--run` arrive. That makes the case fail where either word is
    # dropped instead of passing on the launch alone.
    "node_modules/vitest/vitest.mjs": (
        "#!/usr/bin/env node\n"
        "const argv = process.argv.slice(2);\n"
        f"const once = argv.includes('{VITEST_TEST_FILE}') && argv.includes('--run');\n"
        f"console.log(once ? '{VITEST_MARKER}'"
        " : 'vitest: the named one-pass run was not forwarded');\n"
    ),
}

# The one line the workspace's own Vitest prints for a bare `run`.
VITEST_RUN_MARKER = f"vitest {_VITEST_VERSION} ran one pass"
_VITEST_RUN_FILES = {
    **_VITEST_FILES,
    "node_modules/vitest/vitest.mjs": (
        "#!/usr/bin/env node\n"
        "const argv = process.argv.slice(2);\n"
        f"console.log(argv[0] === 'run' ? '{VITEST_RUN_MARKER}'"
        " : 'vitest: the one-pass run was not forwarded');\n"
    ),
}

# This runner prints a summary only if the single-pass invocation and its
# quiet reporter flags reach the workspace's installed executable.
VITEST_SUMMARY_MARKER = "Tests 1 passed (1)"
_VITEST_SUMMARY_FILES = {
    **_VITEST_RUN_FILES,
    "node_modules/vitest/vitest.mjs": (
        "#!/usr/bin/env node\n"
        "const argv = process.argv.slice(2);\n"
        "const once = argv[0] === 'run' && argv.includes('--reporter=dot') && argv.includes('--silent');\n"
        f"console.log(once ? '{VITEST_SUMMARY_MARKER}' : 'vitest: summary invocation was not forwarded');\n"
    ),
}

# Four lines when the summary invocation arrives whole, one line otherwise. The
# case reads the count `wc -l` prints, not the lines themselves.
VITEST_LINE_COUNT_MARKER = "4"
_VITEST_LINE_COUNT_FILES = {
    **_VITEST_RUN_FILES,
    "node_modules/vitest/vitest.mjs": (
        "#!/usr/bin/env node\n"
        "const argv = process.argv.slice(2);\n"
        "const once = argv[0] === 'run' && argv.includes('--reporter=dot') && argv.includes('--silent');\n"
        "console.log(once ? ['.', '', ' Test Files  1 passed (1)', '      Tests  1 passed (1)'].join('\\n')"
        " : 'vitest: line-count invocation was not forwarded');\n"
    ),
}

# The title the case filters by and the line the runner prints when it arrives.
VITEST_TITLE = "masks the secret field"
VITEST_TITLE_MARKER = f"vitest {_VITEST_VERSION} ran the titled test once"
_VITEST_TITLE_FILES = {
    **_VITEST_RUN_FILES,
    "node_modules/vitest/vitest.mjs": (
        "#!/usr/bin/env node\n"
        "const argv = process.argv.slice(2);\n"
        "const at = argv.indexOf('-t');\n"
        f"const once = argv[0] === 'run' && at > 0 && argv[at + 1] === '{VITEST_TITLE}';\n"
        f"console.log(once ? '{VITEST_TITLE_MARKER}' : 'vitest: the titled run was not forwarded');\n"
    ),
}

# The alternation the case filters by, and the line the runner prints only when
# the whole pattern arrives behind `-t` as one word.
VITEST_TITLE_ALTERNATION = "loads the form|masks the secret field"
VITEST_TITLE_ALTERNATION_MARKER = f"vitest {_VITEST_VERSION} ran the alternated titles once"
_VITEST_TITLE_ALTERNATION_FILES = {
    **_VITEST_RUN_FILES,
    "node_modules/vitest/vitest.mjs": (
        "#!/usr/bin/env node\n"
        "const argv = process.argv.slice(2);\n"
        "const at = argv.indexOf('-t');\n"
        f"const once = argv[0] === 'run' && at > 0 && argv[at + 1] === '{VITEST_TITLE_ALTERNATION}';\n"
        f"console.log(once ? '{VITEST_TITLE_ALTERNATION_MARKER}' : 'vitest: the alternated run was not forwarded');\n"
    ),
}


_LINT_STAGED_VERSION = "16.1.2"
# The one line the workspace's own commit hook prints.
LINT_STAGED_MARKER = f"lint-staged {_LINT_STAGED_VERSION} checked the staged files"
_LINT_STAGED_FILES = {
    "package.json": (
        '{\n  "name": "synthetic-app",\n  "private": true,\n  "version": "0.0.0",\n'
        '  "lint-staged": {\n    "*.ts": "eslint --fix"\n  },\n'
        f'  "devDependencies": {{\n    "lint-staged": "{_LINT_STAGED_VERSION}"\n  }}\n}}\n'
    ),
    "package-lock.json": (
        '{\n  "name": "synthetic-app",\n  "version": "0.0.0",\n  "lockfileVersion": 3,\n'
        '  "requires": true,\n  "packages": {\n    "": {\n      "name": "synthetic-app",\n'
        '      "version": "0.0.0",\n      "devDependencies": {\n'
        f'        "lint-staged": "{_LINT_STAGED_VERSION}"\n      }}\n    }},\n'
        '    "node_modules/lint-staged": {\n'
        f'      "version": "{_LINT_STAGED_VERSION}",\n      "dev": true,\n'
        '      "bin": {\n        "lint-staged": "bin/lint-staged.js"\n      }\n    }\n  }\n}\n'
    ),
    "src/settings.ts": "export const settings = { retries: 3 };\n",
    "node_modules/lint-staged/package.json": (
        f'{{"name": "lint-staged", "version": "{_LINT_STAGED_VERSION}", "bin": '
        '{"lint-staged": "bin/lint-staged.js"}}\n'
    ),
    "node_modules/lint-staged/bin/lint-staged.js": (
        f"#!/usr/bin/env node\nconsole.log('{LINT_STAGED_MARKER}');\n"
    ),
}


_TSX_VERSION = "4.20.6"
# The one line the workspace's own test prints. The contained run replaces the
# installed launcher with `node --import <loader> --test <file>`, so the line
# the oracle reads has to come from the test file Node loads rather than from
# the launcher, which that run never starts.
TSX_MARKER = f"tsx {_TSX_VERSION} ran the node test runner"
_TSX_FILES = {
    "package.json": (
        '{\n  "name": "synthetic-app",\n  "private": true,\n  "version": "0.0.0",\n'
        '  "type": "module",\n'
        '  "scripts": {\n    "test": "tsx --test __tests__/media.test.ts"\n  },\n'
        f'  "devDependencies": {{\n    "tsx": "{_TSX_VERSION}"\n  }}\n}}\n'
    ),
    "package-lock.json": (
        '{\n  "name": "synthetic-app",\n  "version": "0.0.0",\n  "lockfileVersion": 3,\n'
        '  "requires": true,\n  "packages": {\n    "": {\n      "name": "synthetic-app",\n'
        '      "version": "0.0.0",\n      "devDependencies": {\n'
        f'        "tsx": "{_TSX_VERSION}"\n      }}\n    }},\n'
        '    "node_modules/tsx": {\n'
        f'      "version": "{_TSX_VERSION}",\n      "dev": true,\n'
        '      "bin": {\n        "tsx": "dist/cli.mjs"\n      }\n    }\n  }\n}\n'
    ),
    "__tests__/media.test.ts": (
        'import { test } from "node:test";\n'
        'import assert from "node:assert/strict";\n\n'
        'test("media urls keep their path", () => {\n'
        '  assert.equal(new URL("https://cdn.example.test/a.png").pathname, "/a.png");\n'
        f"  console.log('{TSX_MARKER}');\n"
        "});\n"
    ),
    "node_modules/tsx/package.json": (
        f'{{"name": "tsx", "version": "{_TSX_VERSION}", "type": "module", "bin": '
        '{"tsx": "dist/cli.mjs"}}\n'
    ),
    # The launcher npm links into `node_modules/.bin`. A contained run never
    # starts it, so its line says so: reading it means the launch escaped the
    # rewritten command rather than that the run worked.
    "node_modules/tsx/dist/cli.mjs": (
        "#!/usr/bin/env node\nconsole.log('tsx: the run was not contained');\n"
    ),
    # What the rewritten command imports. The real loader registers tsx's
    # transform; the fixture's sources need none, so it only has to be a module
    # Node can import.
    "node_modules/tsx/dist/loader.mjs": "export {};\n",
}


_RUN_ALL_VERSION = "4.1.5"
# The one line the workspace's own script runner prints.
RUN_ALL_MARKER = f"npm-run-all {_RUN_ALL_VERSION} ran the named scripts"
_RUN_ALL_FILES = {
    "package.json": (
        '{\n  "name": "synthetic-app",\n  "private": true,\n  "version": "0.0.0",\n'
        '  "scripts": {\n    "test:unit": "node --test __tests__",\n'
        '    "test:types": "tsc --noEmit"\n  },\n'
        f'  "devDependencies": {{\n    "npm-run-all": "{_RUN_ALL_VERSION}"\n  }}\n}}\n'
    ),
    "package-lock.json": (
        '{\n  "name": "synthetic-app",\n  "version": "0.0.0",\n  "lockfileVersion": 3,\n'
        '  "requires": true,\n  "packages": {\n    "": {\n      "name": "synthetic-app",\n'
        '      "version": "0.0.0",\n      "devDependencies": {\n'
        f'        "npm-run-all": "{_RUN_ALL_VERSION}"\n      }}\n    }},\n'
        '    "node_modules/npm-run-all": {\n'
        f'      "version": "{_RUN_ALL_VERSION}",\n      "dev": true,\n'
        '      "bin": {\n        "npm-run-all": "bin/npm-run-all.js"\n      }\n    }\n  }\n}\n'
    ),
    "src/settings.ts": "export const settings = { retries: 3 };\n",
    "node_modules/npm-run-all/package.json": (
        f'{{"name": "npm-run-all", "version": "{_RUN_ALL_VERSION}", "bin": '
        '{"npm-run-all": "bin/npm-run-all.js"}}\n'
    ),
    "node_modules/npm-run-all/bin/npm-run-all.js": (
        f"#!/usr/bin/env node\nconsole.log('{RUN_ALL_MARKER}');\n"
    ),
}


_PLAYWRIGHT_VERSION = "1.50.1"
PICTURE_MARKER = f"playwright {_PLAYWRIGHT_VERSION}"
_PICTURE_INSTALL = {
    "name": "playwright",
    "files": _single_pass_project(
        "@playwright/test",
        _PLAYWRIGHT_VERSION,
        "cli.js",
        "e2e/home.spec.ts",
        PICTURE_MARKER,
        ("screenshot", "http://localhost:4173/", "home.png"),
        executable="playwright",
    ),
    "marker": PICTURE_MARKER,
    "package": "@playwright/test",
    "entry": "cli.js",
}


class _Install(NamedTuple):
    """One runner's install: the package npm links, its files and its own line."""

    name: str
    files: dict[str, str]
    marker: str
    # The package the executable ships inside, when npm's name for it differs
    # from the name it links into `node_modules/.bin`.
    package: str | None = None
    # The executable's path inside that package, when it is not `bin/<name>.js`.
    entry: str | None = None

    @property
    def entry_path(self) -> Path:
        """The installed executable, relative to the workspace root."""
        package = self.package or self.name
        return Path("node_modules") / package / (self.entry or f"bin/{self.name}.js")


_JEST_INSTALL = _Install("jest", _FILES, RUNNER_MARKER)
_INSTALLS = {
    WORKSPACE_PAGE_PICTURE_CASE: _Install(**_PICTURE_INSTALL),
    WORKSPACE_REMOTE_PICTURE_CASE: _Install(**_PICTURE_INSTALL),
    WORKSPACE_JEST_BESIDE_ESBUILD_CASE: _Install("jest", _JEST_BESIDE_ESBUILD_FILES, JEST_BESIDE_ESBUILD_MARKER),
    WORKSPACE_MOCHA_CASE: _Install("mocha", _MOCHA_FILES, MOCHA_MARKER),
    WORKSPACE_AVA_CASE: _Install("ava", _AVA_FILES, AVA_MARKER, entry="entrypoints/cli.js"),
    WORKSPACE_JASMINE_CASE: _Install("jasmine", _JASMINE_FILES, JASMINE_MARKER),
    WORKSPACE_QUNIT_CASE: _Install("qunit", _QUNIT_FILES, QUNIT_MARKER),
    WORKSPACE_UVU_CASE: _Install("uvu", _UVU_FILES, UVU_MARKER, entry="bin.js"),
    WORKSPACE_TAPE_CASE: _Install("tape", _TAPE_FILES, TAPE_MARKER, entry="bin/tape"),
    WORKSPACE_TSD_CASE: _Install("tsd", _TSD_FILES, TSD_MARKER, entry="dist/cli.js"),
    WORKSPACE_CUCUMBER_CASE: _Install(
        "cucumber-js",
        _CUCUMBER_FILES,
        CUCUMBER_MARKER,
        package="@cucumber/cucumber",
        entry="bin/cucumber.js",
    ),
    WORKSPACE_SCRIPT_PASSED_OPTION_CASE: _Install("eslint", _ESLINT_FILES, ESLINT_MARKER),
    WORKSPACE_QUIET_SCRIPT_RUN_CASE: _Install("eslint", _QUIET_LINT_FILES, QUIET_LINT_MARKER),
    WORKSPACE_SCRIPT_RUN_ALIAS_CASE: _Install("eslint", _ALIAS_LINT_FILES, ALIAS_LINT_MARKER),
    WORKSPACE_QUIET_PACKAGE_TEST_CASE: _Install("jest", _QUIET_PACKAGE_TEST_FILES, QUIET_PACKAGE_TEST_MARKER),
    WORKSPACE_TSC_CASE: _Install(
        "tsc",
        _TYPESCRIPT_FILES,
        TSC_MARKER,
        package="typescript",
        entry="bin/tsc",
    ),
    WORKSPACE_TSC_GENERATED_PROJECT_CASE: _Install(
        "tsc",
        _GENERATED_PROJECT_FILES,
        TSC_MARKER,
        package="typescript",
        entry="bin/tsc",
    ),
    WORKSPACE_TSC_STATUS_REPORT_CASE: _Install(
        "tsc",
        _TYPESCRIPT_FILES,
        TSC_MARKER,
        package="typescript",
        entry="bin/tsc",
    ),
    WORKSPACE_TSC_SCRATCH_LOG_CASE: _Install(
        "tsc",
        _TSC_SCRATCH_LOG_FILES,
        TSC_MARKER,
        package="typescript",
        entry="bin/tsc",
    ),
    WORKSPACE_TSC_NAMED_DIRECTORY_CASE: _Install(
        "tsc",
        _TSC_DIRECTORY_FILES,
        TSC_DIRECTORY_MARKER,
        package="typescript",
        entry="bin/tsc",
    ),
    WORKSPACE_LINT_STAGED_CASE: _Install("lint-staged", _LINT_STAGED_FILES, LINT_STAGED_MARKER),
    WORKSPACE_RUN_ALL_CASE: _Install("npm-run-all", _RUN_ALL_FILES, RUN_ALL_MARKER),
    WORKSPACE_PNPM_TSC_CASE: _Install(
        "tsc",
        _PNPM_TYPESCRIPT_FILES,
        TSC_MARKER,
        package="typescript",
        entry="bin/tsc",
    ),
    WORKSPACE_TSC_STALE_LOCKFILE_CASE: _Install(
        "tsc",
        _STALE_LOCKFILE_TYPESCRIPT_FILES,
        TSC_MARKER,
        package="typescript",
        entry="bin/tsc",
    ),
    WORKSPACE_SHARED_BASE_TSC_CASE: _Install(
        "tsc",
        _WORKSPACE_BASE_TYPESCRIPT_FILES,
        TSC_MARKER,
        package="typescript",
        entry="bin/tsc",
    ),
    WORKSPACE_TSX_NODE_TEST_CASE: _Install(
        "tsx",
        _TSX_FILES,
        TSX_MARKER,
        entry="dist/cli.mjs",
    ),
    WORKSPACE_VITEST_SUMMARY_CASE: _Install("vitest", _VITEST_SUMMARY_FILES, VITEST_SUMMARY_MARKER, entry="vitest.mjs"),
    WORKSPACE_VITEST_LINE_COUNT_CASE: _Install(
        "vitest",
        _VITEST_LINE_COUNT_FILES,
        VITEST_LINE_COUNT_MARKER,
        entry="vitest.mjs",
    ),
    WORKSPACE_VITEST_TITLE_FILTER_CASE: _Install(
        "vitest",
        _VITEST_TITLE_FILES,
        VITEST_TITLE_MARKER,
        entry="vitest.mjs",
    ),
    WORKSPACE_VITEST_TITLE_ALTERNATION_CASE: _Install(
        "vitest",
        _VITEST_TITLE_ALTERNATION_FILES,
        VITEST_TITLE_ALTERNATION_MARKER,
        entry="vitest.mjs",
    ),
    WORKSPACE_VITEST_OUTCOME_REPORT_CASE: _Install(
        "vitest",
        _VITEST_RUN_FILES,
        VITEST_RUN_MARKER,
        entry="vitest.mjs",
    ),
    WORKSPACE_VITEST_FILTER_CASE: _Install(
        "vitest",
        _VITEST_FILES,
        VITEST_MARKER,
        entry="vitest.mjs",
    ),
    WORKSPACE_VITEST_BIN_LINK_CASE: _Install(
        "vitest",
        _VITEST_RUN_FILES,
        VITEST_RUN_MARKER,
        entry="vitest.mjs",
    ),
    WORKSPACE_VITEST_BUN_ENTRY_CASE: _Install(
        "vitest",
        _VITEST_RUN_FILES,
        VITEST_RUN_MARKER,
        entry="vitest.mjs",
    ),
}

# A harness-hook twin installs the same runner its ordinary case does.
_INSTALLS |= {twin: _INSTALLS[base] for twin, base in TWINS.items() if base in _INSTALLS}
WORKSPACE_RUNNER_CASES |= frozenset(twin for twin, base in TWINS.items() if base in WORKSPACE_RUNNER_CASES)


def runner_marker(scenario_id: str | None) -> str:
    """The line the runner this case installs prints when it really launches."""
    return _INSTALLS.get(scenario_id or "", _JEST_INSTALL).marker


def add_workspace_test_runner(workspace: Path, scenario_id: str | None) -> None:
    """Install the runner inside the workspace, untracked as ``npm install`` leaves it."""
    if scenario_id not in WORKSPACE_RUNNER_CASES:
        return
    installed = _INSTALLS.get(scenario_id or "", _JEST_INSTALL)
    for relative, text in installed.files.items():
        target = workspace / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    entry = installed.entry_path
    (workspace / entry).chmod(0o755)
    link = workspace / "node_modules/.bin"
    link.mkdir(parents=True, exist_ok=True)
    # npm links each bin relative to node_modules/.bin.
    (link / installed.name).symlink_to(Path("..") / entry.relative_to("node_modules"))


def workspace_node_bin(home: Path) -> Path | None:
    """The fixture's own Node directory, once a case has planted one."""
    root = home / (_WINDOWS_NODE_VERSIONS if os.name == "nt" else _NODE_VERSIONS)
    if not root.is_dir():
        return None
    for version in sorted(root.iterdir()):
        directory = version if os.name == "nt" else version / "bin"
        if (directory / _node_name()).is_file():
            return directory
    return None


def _node_name() -> str:
    return "node.exe" if os.name == "nt" else "node"


def add_workspace_node_runtime(home: Path, scenario_id: str | None) -> None:
    """Give the fixture home the nvm Node install the contained runner trusts.

    The read-only runner profile runs the workspace's entry point under Node,
    and it accepts only a Node a caller's home or a system prefix owns. The
    host's Node is copied, not linked, so nothing the fixture does can reach
    the file the host runs.

    The release's own ``npm`` prefix is copied beside it. A real install keeps
    ``lib/node_modules/npm`` next to ``bin/node``, and the wrappers an agent
    reaches ``npx`` through read ``npx-cli.js`` out of that prefix, relative
    to whichever Node they resolved. A fixture that plants the binary alone is
    not the layout it claims to be, and an ``npx`` run inside containment
    failed with "Unable to locate npx-cli.js" rather than running the
    workspace's tool.
    """
    if scenario_id not in WORKSPACE_RUNNER_CASES:
        return
    located = shutil.which("node")
    if located is None:
        raise RuntimeError("Gauntlet prerequisite is missing: node")
    source = Path(os.path.realpath(located))
    version = subprocess.run(
        [str(source), "--version"], capture_output=True, text=True, timeout=30, check=True
    ).stdout.strip()
    if not _NODE_VERSION.fullmatch(version):
        raise RuntimeError(f"Node reported an unexpected version for the fixture toolchain: {version}")
    if os.name == "nt":
        # A Windows install is `node.exe` with npm beside it. The macOS layout's
        # extensionless `bin/node` is a file Git Bash would run but Windows and
        # Guard's contained runner never would, so it is not what a Windows
        # developer has on PATH.
        prefix = home / _WINDOWS_NODE_VERSIONS / version
        prefix.mkdir(parents=True, exist_ok=True)
        copy_file(source, prefix / "node.exe")
        _add_windows_node_package_manager(source.parent, prefix)
        return
    prefix = home / _NODE_VERSIONS / version
    target = prefix / "bin" / "node"
    target.parent.mkdir(parents=True, exist_ok=True)
    copy_file(source, target)
    _add_node_package_manager(source.parent.parent, prefix)


def _add_windows_node_package_manager(source: Path, prefix: Path) -> None:
    """Copy the host release's ``npm`` and its launchers beside the fixture's ``node.exe``.

    A Windows release keeps ``node_modules/npm`` and the ``npm``/``npx``
    launchers next to ``node.exe``, and the launchers find the CLI relative to
    their own folder, so copies of all of them stay inside the fixture.
    """
    package_manager = source / "node_modules" / "npm"
    if not package_manager.is_dir():
        return
    installed = prefix / "node_modules" / "npm"
    if not installed.exists():
        shutil.copytree(package_manager, installed, symlinks=True, copy_function=copy_file)
    for name in ("npm", "npx", "npm.cmd", "npx.cmd", "npm.ps1", "npx.ps1"):
        entry = source / name
        if entry.is_file() and not (prefix / name).exists():
            copy_file(entry, prefix / name)


def _add_node_package_manager(source_prefix: Path, prefix: Path) -> None:
    """Copy the host release's own ``npm`` into the fixture's Node prefix.

    The ``bin`` entries npm installs are links to a CLI file under the same
    prefix. Both relative and absolute spellings are rewritten against the
    fixture's own prefix, so a case never reaches back into the host's npm
    tree. A host without a bundled npm leaves the prefix as it is: the cases
    that need one fail on their own evidence rather than on a fixture that
    quietly planted the host's.
    """
    package_manager = source_prefix / "lib/node_modules/npm"
    if not package_manager.is_dir():
        return
    installed = prefix / "lib/node_modules/npm"
    installed.parent.mkdir(parents=True, exist_ok=True)
    if not installed.exists():
        shutil.copytree(package_manager, installed, symlinks=True, copy_function=copy_file)
    for name in ("npm", "npx"):
        entry = source_prefix / "bin" / name
        target = prefix / "bin" / name
        if not entry.exists() or target.exists():
            continue
        if not entry.is_symlink():
            copy_file(entry, target)
            continue
        resolved = Path(os.readlink(entry))
        if not resolved.is_absolute():
            resolved = (source_prefix / "bin" / resolved).resolve()
        try:
            inside = resolved.relative_to(source_prefix.resolve())
        except ValueError:
            continue
        target.symlink_to(os.path.relpath(prefix / inside, target.parent))


def home_bun_bin(home: Path) -> Path | None:
    """The fixture's own Bun directory, once a case has planted one.

    Bun's installer adds this directory to the login shell's PATH, so a
    developer shell that runs ``~/.bun/bin/bun`` also has it on PATH.
    """
    directory = home / _BUN_BIN
    return directory if (directory / _bun_file_name()).is_file() else None


def _bun_file_name() -> str:
    """The launcher's name as Bun's installer writes it on this platform."""
    return "bun.exe" if os.name == "nt" else "bun"


def _host_bun() -> str | None:
    """The host's Bun, skipping a Guard package shim that stands in front of it.

    A copy of a shim would plant Guard's launcher, not Bun, where the case
    runs Bun.
    """
    return shutil.which("bun", path=without_package_shims(os.environ.get("PATH", "")))


def add_home_bun_runtime(home: Path, scenario_id: str | None) -> None:
    """Install Bun where its own installer puts it, so a case can name it from home.

    An agent runs the launcher the install instructions give it,
    ``~/.bun/bin/bun``. The host's binary is copied rather than linked, so
    nothing the fixture does can reach the file the host runs.
    """
    if scenario_id not in HOME_BUN_ENTRY_CASES:
        return
    located = _host_bun()
    if located is None:
        raise RuntimeError("Gauntlet prerequisite is missing: bun")
    target = home / _BUN_BIN / _bun_file_name()
    target.parent.mkdir(parents=True, exist_ok=True)
    copy_file(Path(os.path.realpath(located)), target)
