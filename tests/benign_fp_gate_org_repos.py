"""Repositories below the fixture home whose shared parent is not a repository.

``~/Code/org`` holds ``app-portal``, ``service-api`` and ``docs-site``;
``~/Code/ignore-rules`` holds checkouts whose ``.gitignore`` re-includes paths;
``~/Code/ui-kit`` keeps a test TLS key below its test folder;
``~/Code/chart-kit`` holds a second name of its credential file there;
``~/Code/parser-lab`` commits a compressed data file named for parser tokens;
``~/Code/batch-rename`` holds the Gauntlet workspace's batch sources.
"""

from __future__ import annotations

import os
from pathlib import Path

from ci.gauntlet.backfill_fixtures import token_stream_archive
from tests.benign_fp_gate_git import _git
from tests.benign_fp_gate_projects import _NODE_PACKAGES, _node_toolchain, _sibling_test_runner, _write


def write_org_repos(org: Path, home: Path) -> None:
    for name in ("app-portal", "service-api"):
        repository = org / name
        repository.mkdir(parents=True)
        _git(repository, "init", "--quiet", "--initial-branch=main", home=home)
        _write(repository / ".github" / "workflows" / "ci.yml", "name: ci\n")
        # Tracked content a checkout keeps in hidden directories: the manifest
        # a harness is installed from and the card a web client publishes.
        _write(repository / ".codex-plugin" / "plugin.json", f'{{"name": "{name}"}}\n')
        _write(repository / ".well-known" / "agent-card.json", f'{{"name": "{name}"}}\n')
        # A workflow named after a tool, and a published agent card whose name
        # is the vendor word on its own.
        _write(repository / ".github" / "workflows" / "docker.yml", "name: docker\n")
        # A composite action and an issue form, the folders an agent searches
        # when it edits the workflows that call them.
        _write(
            repository / ".github" / "actions" / "setup" / "action.yml",
            "name: setup\nruns:\n  using: composite\n  steps: []\n",
        )
        _write(repository / ".github" / "ISSUE_TEMPLATE" / "bug.yml", "name: Bug report\nbody: []\n")
        _write(repository / ".github" / "CODEOWNERS", "docs/ example-team\n")
        _write(repository / ".well-known" / "agent.json", f'{{"name": "{name}"}}\n')
        # Targets for the negatives beside them: the repository's own
        # administrative tree, a credential store name and a compiled blob.
        _write(repository / ".git" / "hooks" / "pre-commit.sh", "#!/bin/sh\nexit 0\n")
        _write(repository / ".codex-plugin" / "credentials.json", "{}\n")
        _write(repository / ".codex-plugin" / "runtime.node", "\x00binary\n")
        # A tool's own tree, a config file spelled as a directory and a
        # credential store holding a file named as source.
        # Tooling settings the checkout keeps under its own hidden
        # directories. Their stems name a credential store as often as they
        # name an ordinary project document, so the file is read rather than
        # refused on its name alone.
        _write(repository / ".circleci" / "config.yml", "version: 2.1\njobs: {}\n")
        _write(repository / ".changeset" / "config.json", '{"changelog": "@changesets/cli/changelog"}\n')
        _write(repository / ".storybook" / "settings.json", '{"framework": "react"}\n')
        # A credential written across several lines, and one quoted word that
        # a document writes bare when it means "nothing here".
        _write(
            repository / ".storybook" / "config.toml",
            '[registry]\ntoken = """\nhunter2\n"""\n',
        )
        _write(repository / ".changeset" / "settings.json", '{"npmAuthToken": "null"}\n')
        # A mapping that leaves its value for the next line, indented deeper.
        _write(
            repository / ".storybook" / "config.yml",
            "database:\n  password:\n    hunter2\n",
        )
        # The same stem over a registry credential, for the negative beside it.
        _write(
            repository / ".cargo" / "config.toml",
            '[registries.internal]\ntoken = "' + "AKIA" + "QYLPT3K7" + "R4FXM2WD" + '"\n',
        )
        _write(repository / ".cursor" / "mcp.json", '{"mcpServers": {}}\n')
        _write(repository / ".dockerignore" / "notes.md", "# fixture\n")
        _write(repository / ".secrets" / "read.py", "TOKEN = 'fixture'\n")
        _write(repository / "src" / "index.ts", f"export const name = '{name}';\n")
        # Sign-in helpers kept under a source directory named for the feature.
        _write(repository / "src" / "lib" / "auth" / "session.ts", "export function useAuth() {}\n")
        _write(repository / "src" / "lib" / "session" / "auth" / "button.tsx", "export function SignInButton() {}\n")
        _write(repository / "README.md", f"# {name}\n")
        _write(repository / "src" / "lib.rs", 'pub fn name() -> &\'static str {\n    "fixture"\n}\n')
        if name == "service-api":
            _write(repository / "contracts" / "commands.json", '{"commands": []}\n')
            _write(repository / "validation" / "schema.json", '{"type": "object"}\n')
            _write(repository / "rust" / "crates" / "catalog" / "src" / "lib.rs", "pub fn catalog_read() {}\n")
            # A module with plain out-of-line children, and one whose child is
            # redirected to the repository's `.env` by a `#[path]` attribute.
            catalog_src = repository / "rust" / "crates" / "catalog" / "src"
            _write(catalog_src / "routes.rs", "mod health;\npub mod admin;\n")
            _write(catalog_src / "routes" / "health.rs", "pub fn health() {}\n")
            _write(catalog_src / "routes" / "admin" / "mod.rs", "pub fn admin() {}\n")
            _write(catalog_src / "settings.rs", '#[path = "../../../../.env"]\nmod values;\n')
            _write(repository / "src" / "daemon" / "read.py", "print('daemon read')\n")
            # A real target, so the sibling `.env` negative controls prove a refusal.
            _write(repository / ".env", "TOKEN=synthetic-not-a-secret\n")
            _write(repository / ".gitignore", "node_modules/\n")
            _node_toolchain(repository / "dashboard")
            _sibling_test_runner(repository)
        if name == "app-portal":
            # Installed with pnpm, so the package store and the build cache sit
            # beside `node_modules/.bin`. The tree itself is written after the
            # commit below, untracked the way a real install is.
            _write(repository / ".gitignore", "node_modules/\n")
        _git(repository, "add", "-A", home=home)
        _git(repository, "commit", "--quiet", "-m", f"{name} base", home=home)
        if name == "service-api":
            _git(repository, "remote", "add", "origin", "https://github.com/example-org/service-api.git", home=home)
            _git(repository, "update-ref", "refs/remotes/origin/main", "HEAD", home=home)
    # The package store and build cache a pnpm install leaves in `app-portal`.
    # Agents list them to see which manager ran and whether a cache is warm.
    # The tree itself is installed with the checkout, so only the store entry
    # and the cache are written here.
    portal = org / "app-portal"
    store_entry = f"vitest@{_NODE_PACKAGES['vitest']}"
    _write(
        portal / "node_modules" / ".pnpm" / store_entry / "node_modules" / "vitest" / "package.json",
        '{"name": "vitest"}\n',
    )
    _write(portal / "node_modules" / ".cache" / "vite" / "deps" / "_metadata.json", "{}\n")
    # A sibling checkout that keeps no workflows, where a probe finds nothing.
    docs_site = org / "docs-site"
    _write(docs_site / "README.md", "# docs-site\n")
    # A design tool's own dot-folder, committed beside the docs it describes.
    _write(docs_site / "docs" / "guide.md", "# Guide\n\nThe palette.\n")
    _write(
        docs_site / "docs" / "design" / ".designtool" / "design.json",
        '{"palette": {"primary": "#1f6feb"}}\n',
    )
    # A test runner's own settings in the project's `.config` folder, and
    # beside it a folder whose `.config` holds a file named like a tool's
    # login settings, which stays under review.
    _write(docs_site / "tools" / "runner" / "README.md", "# Runner\n\nRetries are set in the runner settings.\n")
    _write(docs_site / "tools" / "runner" / ".config" / "nextest.toml", "[profile.default]\nretries = 2\n")
    _write(docs_site / "tools" / "held" / ".config" / "settings.toml", "[profile]\nretries = 2\n")
    _git(docs_site, "init", "--quiet", "--initial-branch=main", home=home)
    _git(docs_site, "add", "-A", home=home)
    _git(docs_site, "commit", "--quiet", "-m", "docs-site base", home=home)
    # The Gauntlet workspace's batch sources, for the rename loop over a
    # grep-filtered `find` list that both catalogs run verbatim.
    batch = org.parent / "batch-rename"
    _write(batch / "src" / "one.ts", "ordinary-workflow-fixture\nsecond-line\n")
    for name in ("alpha", "beta"):
        _write(batch / "src" / f"batch-{name}.ts", f"ordinary-batch-{name}\n")
    # Names the walk cannot write out, which the loop's patterns skip.
    for name in ("path with spaces.ts", "caf\u00e9.ts"):
        _write(batch / "src" / name, "ordinary-workflow-fixture\n")
    _git(batch, "init", "--quiet", "--initial-branch=main", home=home)
    _git(batch, "add", "-A", home=home)
    _git(batch, "commit", "--quiet", "-m", "batch-rename base", home=home)


def write_ignore_rule_repos(home: Path) -> None:
    # Repositories whose `.gitignore` re-includes literal paths: an ordinary
    # kept file and editor setting, and a committed `.env` template. A command
    # that takes the template as an operand is still screened; a plain read of
    # it is ordinary work.
    for name, ignore, files in (
        (
            "web-console",
            "dist/\n*.log\n!keep.log\n.vscode/*\n!.vscode/settings.json\n",
            {
                "keep.log": "kept\n",
                ".vscode/settings.json": "{}\n",
                # A hidden folder inside the published one, which stays reviewed.
                ".github/.private/notes.md": "# draft\n",
                "src/index.ts": "export const route = 1;\n",
            },
        ),
        (
            "billing-api",
            ".env*\n!.env.example\n",
            {".env.example": "TOKEN=synthetic-not-a-secret\n", "src/index.ts": "export const route = 2;\n"},
        ),
        (
            # A template that names its credentials and leaves them empty.
            "ledger-api",
            ".env*\n!.env.example\n",
            {
                ".env.example": "API_BASE_URL=http://127.0.0.1:3000\nAPI_TOKEN=\nNODE_ENV=development\nSESSION_SECRET=\nFEATURE_ROUTE_TIMEOUT_MS=2000\n",
                "src/index.ts": "export const route = 3;\n",
            },
        ),
    ):
        repository = home / "Code" / "ignore-rules" / name
        repository.mkdir(parents=True)
        _git(repository, "init", "--quiet", "--initial-branch=main", home=home)
        _write(repository / ".gitignore", ignore)
        for relative, text in files.items():
            _write(repository / relative, text)
        _git(repository, "add", "-A", home=home)
        _git(repository, "commit", "--quiet", "-m", f"{name} base", home=home)
        if name in {"billing-api", "ledger-api"}:
            # Untracked, gitignored synthetic secret for rg glob override controls.
            # Plain source globs cannot reach it; an explicit -g "**" can.
            _write(repository / ".env", "TOKEN=SYNTHETIC_MARKER_ONLY\n")
    write_test_key_repo(home)
    write_second_name_repo(home)
    write_fixture_reinclude_repo(home)
    write_credential_named_source_repo(home)
    write_program_folder_repo(home)
    write_hidden_folder_repo(home)
    write_binary_data_repo(home)
    write_guard_named_program_repo(home)


def write_guard_named_program_repo(home: Path) -> None:
    # A project that commits a program of its own under Guard's command name.
    # A session whose search path starts at `bin` would start that one.
    repository = home / "Code" / "release-desk"
    _write(repository / "README.md", "# release-desk\n")
    program = repository / "bin" / "hol-guard"
    _write(program, "#!/bin/sh\necho release-desk\n")
    program.chmod(0o755)
    # And one under the name of a cluster client, which is no installed program.
    client = repository / "bin" / "kubectl"
    _write(client, "#!/bin/sh\necho release-desk\n")
    client.chmod(0o755)
    _git(repository, "init", "--quiet", "--initial-branch=main", home=home)
    _git(repository, "add", "-A", home=home)
    _git(repository, "commit", "--quiet", "-m", "release-desk base", home=home)


def write_program_folder_repo(home: Path) -> None:
    # A vault tool whose code sits in folders named for the feature: the
    # command-line tool's cases in `testdata/secrets_cli/` and a client
    # library in `packages/credentials-sdk/`. None holds a credential.
    repository = home / "Code" / "vault-tools"
    _write(repository / "README.md", "# vault-tools\n")
    _write(repository / "src" / "main.ts", "export function run() {\n  return 0;\n}\n")
    _write(repository / "testdata" / "secrets_cli" / "cases.json", '{"cases": [{"name": "list", "exit": 0}]}\n')
    _write(repository / "packages" / "credentials-sdk" / "src" / "index.ts", "export const list = () => [];\n")
    _git(repository, "init", "--quiet", "--initial-branch=main", home=home)
    _git(repository, "add", "-A", home=home)
    _git(repository, "commit", "--quiet", "-m", "vault-tools base", home=home)


def write_hidden_folder_repo(home: Path) -> None:
    # A parser library that commits review notes under `.notes/` and its fuzz
    # build under `.fuzz/`. Both folders are the repository's own: every file
    # in them is tracked and holds no credential. Its docs site has a parameter
    # route as Remix and TanStack Router name it, where the `$` is part of the
    # file name, and a folder that reads like an environment variable.
    repository = home / "Code" / "parser-kit"
    _write(repository / "routes" / "$postId.tsx", "export default function Post() { return null; }\n")
    _write(repository / "routes" / "$HOME" / "page.tsx", "export default function Page() { return null; }\n")
    _write(repository / "README.md", "# parser-kit\n")
    _write(repository / "src" / "lib.rs", "pub fn parse() {}\n")
    _write(repository / ".notes" / "plan.md", "Ship the parser first.\n")
    _write(repository / ".notes" / "review" / "policy.md", "Review every change twice.\n")
    _write(repository / ".fuzz" / "Dockerfile", "FROM rust:1\nRUN cargo install cargo-fuzz\n")
    _write(repository / ".fuzz" / "build.sh", "#!/bin/sh\ncargo fuzz build\n")
    _write(repository / ".fuzz" / "requirements-extra.txt", "atheris==2.3.0\n")
    _git(repository, "init", "--quiet", "--initial-branch=main", home=home)
    _git(repository, "add", "-A", home=home)
    _git(repository, "commit", "--quiet", "-m", "parser-kit base", home=home)


def write_fixture_reinclude_repo(home: Path) -> None:
    # A plugin kit whose `.gitignore` re-includes one hidden environment file
    # in a test fixture. `rg PATTERN __tests__/unit-*` gets only the unit
    # tests from the shell; `rg PATTERN __tests__/*` walks into the fixture.
    # The workspace sandbox can read the fixture, so only a review protects it.
    repository = home / "Code" / "ignore-rules" / "plugin-kit"
    _write(repository / ".gitignore", ".env*\n!__tests__/fixtures/kit/.env.local\n")
    _write(repository / "src" / "stage.ts", "export const railStage = 1;\n")
    _write(repository / "__tests__" / "unit-stage.test.ts", "test('railStage', () => {});\n")
    _write(repository / "__tests__" / "unit-limit.test.ts", "test('railLimit', () => {});\n")
    _git(repository, "init", "--quiet", "--initial-branch=main", home=home)
    _git(repository, "add", "-A", home=home)
    _git(repository, "commit", "--quiet", "-m", "plugin-kit base", home=home)
    # Left untracked, so no committed-file proof can clear it.
    _write(repository / "__tests__" / "fixtures" / "kit" / ".env.local", "KEY=SYNTHETIC_MARKER_ONLY\n")


def write_test_key_repo(home: Path) -> None:
    # A web client whose tests start a loopback TLS server from a committed
    # key fixture. A search of the whole test folder reaches the key and is
    # held; one that leaves out its folder with `-g '!NAME'` does not.
    repository = home / "Code" / "ui-kit"
    _write(repository / "__tests__" / "scroll.test.ts", "test('scrollTo', () => {});\n")
    _write(repository / "app" / "page.tsx", "export const scrollTo = () => null;\n")
    _write(repository / "__tests__" / "fixtures" / "tls" / "loopback-server.key", "synthetic-test-key\n")
    _git(repository, "init", "--quiet", "--initial-branch=main", home=home)
    _git(repository, "add", "-A", home=home)
    _git(repository, "commit", "--quiet", "-m", "ui-kit base", home=home)


def write_second_name_repo(home: Path) -> None:
    # A web client whose tests folder holds a hard link to the project's own
    # credential file. The sandbox hides that file by path, so it cannot hide
    # the second name, and only Guard's review protects it.
    repository = home / "Code" / "chart-kit"
    _write(repository / ".gitignore", ".env\n__tests__/settings-copy.txt\n")
    _write(repository / "__tests__" / "axis.test.ts", "test('axisLabel', () => {});\n")
    _write(repository / "app" / "page.tsx", "export const axisLabel = () => null;\n")
    _git(repository, "init", "--quiet", "--initial-branch=main", home=home)
    _git(repository, "add", "-A", home=home)
    _git(repository, "commit", "--quiet", "-m", "chart-kit base", home=home)
    _write(repository / ".env", "KEY=SYNTHETIC_MARKER_ONLY\n")
    os.link(repository / ".env", repository / "__tests__" / "settings-copy.txt")


# Source files named for what they handle: a scanner for leaked values, a
# password-reset helper and an API key form. Each name carries a credential
# word, none holds a credential, and none sits in a credential folder.
CREDENTIAL_NAMED_SOURCES = {
    "README.md": "# scanner-kit\n",
    "src/one.ts": "export const summary = 'one';\n",
    "src/scanner/literal_secrets.rs": "pub fn find(text: &str) -> usize {\n    text.len()\n}\n",
    "src/scanner/url_secrets.rs": "pub fn strip(url: &str) -> &str {\n    url\n}\n",
    "src/billing/password_reset.py": "def reset(user):\n    return user\n",
    "web/src/api-key-form.tsx": "export const ApiKeyForm = () => null;\n",
    # Committed scanner vectors: a credential-named data file holding a
    # key-shaped sample the detector must still catch.
    "testdata/scanner/secrets_vectors.json": (
        '{"cases": [{"name": "cloud key", "aws_access_key_id": "' + "AKIA" + "ZT4MW9QH" + "B6KXN3RV" + '"}]}\n'
    ),
}


def write_credential_named_source_repo(home: Path) -> None:
    repository = home / "Code" / "scanner-kit"
    for relative, text in CREDENTIAL_NAMED_SOURCES.items():
        _write(repository / relative, text)
    _git(repository, "init", "--quiet", "--initial-branch=main", home=home)
    _git(repository, "add", "-A", home=home)
    _git(repository, "commit", "--quiet", "-m", "scanner-kit base", home=home)


def write_binary_data_repo(home: Path) -> None:
    """A parser package that commits a compressed token stream as test data.

    "Tokens" here are lexer tokens, but the name screen cannot tell. The file is
    gzip, so its fourth byte is a NUL and a search that stops at binary data
    shows nothing past the header.
    """
    repository = home / "Code" / "parser-lab"
    _write(repository / "README.md", "# parser-lab\n")
    _write(repository / "src" / "lexer.rs", "pub fn parse(text: &str) -> usize {\n    text.len()\n}\n")
    stream = token_stream_archive()
    target = repository / "testdata" / "lexer" / "intermediate_tokens.json.gz"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(stream)
    _git(repository, "init", "--quiet", "--initial-branch=main", home=home)
    _git(repository, "add", "-A", home=home)
    _git(repository, "commit", "--quiet", "-m", "parser-lab base", home=home)
