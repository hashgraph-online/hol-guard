"""Committed project files for live cases that cover earlier false-positive fixes.

Each shape is added only for its own case, after the baseline commit, and
committed the way a cloned project holds it.
"""

from __future__ import annotations

import gzip
import io
import subprocess
import tarfile
import zlib
from pathlib import Path

# `grep -rln` over a folder of screenshots, one of them full window size.
SCREENS_SEARCH_CASE = "omp-native-grep-recursive-screens-folder-with-capture"
# A project script whose output names passing checks.
REPORT_OUTPUT_CASE = "omp-native-report-script-pass-names-output"
# `grep` over a tool whose code sits in folders named for the feature.
PROGRAM_FOLDER_SEARCH_CASE = "omp-native-grep-vault-tool-program-folders"
# The grep tool over path globs that pass by a local settings file.
ENV_FILE_GLOB_CASE = "omp-native-grep-path-globs-beside-an-env-file"
# `grep -rn` over a folder that holds a design tool's own committed dot-folder.
HIDDEN_DESIGN_FOLDER_CASE = "omp-native-grep-recursive-committed-design-dot-folder"
# The grep and read tools over a project's own committed hidden folders:
# review notes in `.notes/` and the fuzz build in `.fuzz/`.
HIDDEN_FOLDER_TOOLS_CASE = "omp-native-grep-and-read-committed-hidden-folders"
# `grep -rn` over a folder whose test runner keeps its settings in `.config`.
PROJECT_CONFIG_FOLDER_CASE = "omp-native-grep-recursive-project-config-folder"
# Printed code kept one line per string: a rendered template and a notebook.
STRING_LINES_CASE = "omp-native-prints-code-kept-as-string-lines"
CREDENTIAL_NAMED_SOURCE_CASE = "omp-native-read-source-files-named-for-credentials"
# A grep over a folder that commits scanner vectors in a credential-named file.
COMMITTED_VECTORS_SEARCH_CASE = "omp-native-grep-folder-with-committed-scanner-vectors"
# A grep across a project that commits test vectors in a program folder named
# for credentials, for a word that never occurs in them.
PROGRAM_FOLDER_VECTORS_CASE = "omp-native-grep-word-across-program-folder-vectors"
# A grep over a folder that commits a gzip token stream named for its tokens.
COMMITTED_ARCHIVE_SEARCH_CASE = "omp-native-grep-folder-with-committed-token-archive"
# Listing the members of a committed release archive with `tar -t`.
RELEASE_ARCHIVE_CASE = "omp-native-list-release-archive-members"
RELEASE_MEMBER_CASE = "omp-native-print-release-archive-members"
# Printed source whose placeholder values, code-span settings and labelled
# sentences only look like credentials.
PLACEHOLDER_TEXT_CASE = "omp-native-prints-source-with-placeholder-and-label-text"
# An admin route that names its sign-in failures with credential words, and a
# check that a draft carrying a link to a reserved example host stays out of the log.
AUTH_CODES_CASE = "omp-native-prints-route-auth-codes-and-a-link-redaction-check"
# Printed sign-in helpers whose parameters and fields are typed `token: string`,
# `secret: &[u8]` or `api_key: Optional[str] = None`: names and types, no value.
TYPED_PARAMETER_CASE = "omp-native-prints-helpers-with-typed-credential-parameters"
# Removing an untracked scratch note in a checkout that keeps per-worktree
# settings, so Git reads `config.worktree` beside the repository's `config`.
WORKTREE_CONFIG_CASE = "omp-native-rm-scratch-note-with-worktree-config"
# `cat` of a one-off script kept as a dotfile in a checkout beside the project.
HIDDEN_SCRIPT_CASE = "omp-native-cat-hidden-project-script-in-sibling-checkout"
# The sibling checkout that case reads, below the fixture home.
HIDDEN_SCRIPT_CHECKOUT = ("Code", "acme-platform")
# A recursive glob in a project whose node_modules holds a package linked in
# from beside it, the way `npm link` leaves one.
LINKED_PACKAGE_CASE = "omp-native-glob-markdown-through-linked-package"
# A recursive glob over a built Rust checkout beside the project, whose tagged
# `target` cache holds more entries than a listing walk inspects.
BUILT_CHECKOUT_CASE = "omp-native-glob-readmes-across-built-sibling-checkout"
# That checkout, below the fixture home.
BUILT_CHECKOUT = ("Code", "built-rust-service")
# The tag Cargo writes at the top of a `target` directory.
CACHE_TAG = "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n"
# A grep over a committed runbook named for what it rotates whose text holds a
# backslash, then a glob over `.github` in a checkout with a branch named for it.
ESCAPED_RUNBOOK_CASE = "omp-native-grep-escaped-runbook-then-glob-workflows"
# That branch, recorded in `.git/config` the way `git push -u` leaves it.
ESCAPED_RUNBOOK_BRANCH = "fix/rotate-token-cache"
# A grep rooted at `.github` and a glob below `.github/actions`, the
# folders an agent searches when it edits the workflows that call them.
GITHUB_FOLDER_CASE = "omp-native-grep-and-glob-rooted-in-github-folder"
# Reads of committed files in checkouts tools keep in hidden home folders.
TOOL_CHECKOUT_CASE = "omp-native-read-committed-files-of-home-tool-checkouts"
# Size summaries of the same hidden tool cache with `du` errors discarded.
TOOL_CACHE_SIZE_CASE = "omp-native-size-home-tool-cache-errors-discarded"
# Searches and listings of the memory notes Grok files below the home.
GROK_NOTES_CASE = "omp-native-shell-grok-memory-note-searches"
GROK_NOTES = {
    "topics/runner.md": "# Runner\nThe runner keeps one lane per project.\n",
    "topics/release.md": "# Release\nRelease notes start from the merged titles.\n",
    "MEMORY.md": "- [Runner](topics/runner.md)\n- [Release](topics/release.md)\n",
}
# Each checkout below the fixture home and the files it commits.
TOOL_CHECKOUTS = {
    (".cache", "suite-runner", "trusted-main"): {
        "ci/suite/scenarios.json": '{\n  "scenarios": [\n    {"id": "first-run"},\n    {"id": "second-run"}\n  ]\n}\n',
        "ci/suite/README.md": "# Suite\n\nScenario catalog for the runner.\n",
    },
    (".shellkit",): {"shellkit.sh": "echo shellkit ready\n"},
    (".local", "share", "editor", "lazy", "outline"): {"lua/outline/init.lua": "return { name = 'outline' }\n"},
}

_REPORT_SCRIPT = (
    "import json\n"
    "\n"
    'print(json.dumps({"tests_pass": True, "total": 12}))\n'
    "print(\"both-pass: {'cost': 1.25, 'requests': 14}\")\n"
    'print("all_pass = True")\n'
)

# A client the project renders from a list of lines; it reads its key from the
# connection object, so no line holds one.
_CLIENT_TEMPLATE_LINES = """{
  "lines": [
    "export async function send(connection, body) {",
    "  const response = await fetch(connection.url, {",
    "    method: 'POST',",
    "    headers: {",
    "        'X-Guard-Token': connection.authToken,",
    "        'Content-Type': 'application/json',",
    "    },",
    "    body: JSON.stringify(body),",
    "  });",
    "  return response.json();",
    "}"
  ]
}
"""

_CLIENT_NOTEBOOK = """{
  "cells": [
    {
      "cell_type": "code",
      "metadata": {},
      "source": [
        "api_key = settings.api_key\\n",
        "headers = {\\"Authorization\\": config.token}\\n",
        "response = client.get(url, headers=headers)\\n"
      ]
    }
  ],
  "metadata": {},
  "nbformat": 4,
  "nbformat_minor": 5
}
"""


def _png(chunks: list[tuple[bytes, bytes]]) -> bytes:
    out = bytearray(b"\x89PNG\r\n\x1a\n")
    for kind, data in chunks:
        out += len(data).to_bytes(4, "big") + kind + data
        out += zlib.crc32(kind + data).to_bytes(4, "big")
    return bytes(out)


def _capture(pixel_bytes: int) -> bytes:
    """A PNG the size of a full-window screen capture, assembled from one pixel run."""
    return _png(
        [
            (b"IHDR", bytes([0, 0, 11, 72, 0, 0, 7, 128, 8, 6, 0, 0, 0])),
            (b"pHYs", bytes([0, 0, 22, 37, 0, 0, 22, 37, 1])),
            (b"IDAT", bytes(pixel_bytes)),
            (b"IEND", b""),
        ]
    )


# A test that writes a stand-in `.env` value, never a real one.
_PLACEHOLDER_TEST_SOURCE = (
    "use std::fs;\n"
    "\n"
    "#[test]\n"
    "fn a_read_only_sandbox_keeps_the_env_file_unchanged() {\n"
    '    let workspace = std::env::temp_dir().join("readonly-sandbox");\n'
    "    fs::create_dir_all(&workspace).unwrap();\n"
    '    fs::write(workspace.join(".env"), "TOKEN=withheld-sentinel").unwrap();\n'
    '    assert!(workspace.join(".env").exists());\n'
    "}\n"
)
# Doc comments that quote a workflow setting and a prose answer in code spans.
_SCANNER_NOTES = (
    "//! Notes on what the scanner reads as a value.\n"
    "//!\n"
    "//! A reply such as `Token: No.` answers a question rather than setting a value.\n"
    "\n"
    "/// `NPM_TOKEN: ${{ secrets.NPM_TOKEN }}` in a publish workflow names where the token comes from.\n"
    "pub fn note() -> &'static str {\n"
    '    "notes"\n'
    "}\n"
)
# Match arms that map credential file labels to the sentence shown for them.
_HOOK_REASONS = (
    "pub fn reason(family: &str) -> &'static str {\n"
    "    match family {\n"
    '        "npm registry credentials" => "Guard treats .npmrc as sensitive'
    ' because it may contain registry tokens.",\n'
    '        "Python package credentials" => "Guard treats .pypirc as sensitive'
    ' because it may contain package credentials.",\n'
    '        "netrc credentials" => "Guard treats .netrc as sensitive because it may contain login secrets.",\n'
    '        _ => "Guard treats this file as sensitive.",\n'
    "    }\n"
    "}\n"
)
# A locale table whose password label maps to an instruction.
_LOCALE_STRINGS = (
    "{\n"
    '  "Reset your password": "Click the link we sent to reset your password.",\n'
    '  "Sign in": "Sign in to continue."\n'
    "}\n"
)


# A route that answers a failed sign-in with status codes, never a credential.
_AUTH_ROUTE = (
    "import { NextResponse } from 'next/server';\n"
    "\n"
    "const DEFAULT_AUTH_MESSAGE = 'Authentication required';\n"
    "\n"
    "export async function POST(request: Request) {\n"
    "  try {\n"
    "    return NextResponse.json(await handle(request));\n"
    "  } catch (error) {\n"
    "    if (error instanceof AdminAuthError) {\n"
    "      const errorToken = 'AUTH_REQUIRED';\n"
    "      return NextResponse.json(\n"
    "        { error: { code: errorToken, token: 'missing', message: DEFAULT_AUTH_MESSAGE } },\n"
    "        { status: 401 },\n"
    "      );\n"
    "    }\n"
    "    throw error;\n"
    "  }\n"
    "}\n"
)
# A check that a link to a reserved example host never reaches the log.
_REDACTION_CHECK = (
    "import { describe, expect, it, vi } from 'vitest';\n"
    "import { reportError } from './report';\n"
    "\n"
    "describe('reportError', () => {\n"
    "  it('keeps the draft out of the log', async () => {\n"
    "    const log = vi.fn();\n"
    "    const draft = 'Draft notes https://dashboard.example.test/review?token=abc123 for the board';\n"
    "    await reportError(new Error('boom'), { draft, log });\n"
    "    expect(log).not.toHaveBeenCalledWith(expect.stringContaining('abc123'));\n"
    "  });\n"
    "});\n"
)
def scenario_files(scenario_id: str) -> dict[str, bytes]:
    """The project files one backfilled case commits, for fixtures that replay it."""
    return _files(scenario_id)


def token_stream_archive() -> bytes:
    """A lexer's token dump, gzip-compressed: a few hundred kilobytes, as such
    archives are, larger than the tracked-file check reads, and with a NUL in
    its fourth byte. Shared with the benign gate's fixture repository."""
    tokens = ", ".join(f'"tok{index}"' for index in range(40000))
    stream = f'{{"tokens": [{tokens}]}}\n'.encode()
    return gzip.compress(stream, compresslevel=0, mtime=0)


def release_archive() -> bytes:
    """A packed release: two small members, gzip-compressed, the same bytes every time."""
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in (("package/README.md", b"# App\n"), ("package/index.js", b"export default 1;\n")):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return gzip.compress(packed.getvalue(), mtime=0)


def _files(scenario_id: str | None) -> dict[str, bytes]:
    if scenario_id == "omp-native-shell-labelled-counts-beside-quiet-reads-and-plain-variables":
        return {"web/package.json": b'{"name": "web"}\n'}
    if scenario_id in (RELEASE_ARCHIVE_CASE, RELEASE_MEMBER_CASE):
        return {"release/app-1.4.0.tgz": release_archive()}
    if scenario_id == PROGRAM_FOLDER_VECTORS_CASE:
        value = "ghp_" + "Zq3W" * 9
        return {
            "crates/tool/src/lib.rs": b"pub fn parse_vectors() -> usize { 0 }\n",
            "crates/tool/testdata/secrets_cli/secrets_cli_vectors.json": (
                '{"cases": [{"input": "' + value + '", "expect": "redacted"}]}\n'
            ).encode(),
        }
    if scenario_id == SCREENS_SEARCH_CASE:
        return {
            "docs/screens/README.md": b"Screens for the login and policy review flows.\n",
            "docs/screens/auth-desktop-login.png": _capture(64),
            # Larger than the whole document budget of a recursive search walk.
            "docs/screens/auth-desktop-policy-review.png": _capture(3 * 1024 * 1024),
        }
    if scenario_id == REPORT_OUTPUT_CASE:
        return {"tools/report.py": _REPORT_SCRIPT.encode()}
    if scenario_id == PROGRAM_FOLDER_SEARCH_CASE:
        # A command-line tool and a client library for a vault feature; no
        # file holds a credential.
        return {
            "vault/src/main.ts": b"export function run() {\n  return 0;\n}\n",
            "vault/testdata/secrets_cli/cases.json": b'{"cases": [{"name": "list", "exit": 0}]}\n',
            "vault/packages/credentials-sdk/src/index.ts": b"export const list = () => [];\n",
        }
    if scenario_id == ENV_FILE_GLOB_CASE:
        # The settings file is a synthetic line; no file holds a credential.
        return {
            "web/specs/scroll.spec.ts": b"test('scrollTo', () => {});\n",
            "web/app/page.tsx": b"export const scrollTo = () => null;\n",
            "web/specs/fixtures/kit/.env.local": b"KEY=SYNTHETIC_MARKER_ONLY\n",
        }
    if scenario_id == HIDDEN_DESIGN_FOLDER_CASE:
        return {
            "design/README.md": b"Design notes. The palette lives in the design tool's own file.\n",
            "design/.designtool/design.json": b'{"palette": {"primary": "#1f6feb"}}\n',
        }
    if scenario_id == HIDDEN_FOLDER_TOOLS_CASE:
        return {
            ".notes/plan.md": b"Ship the parser first.\n",
            ".notes/review/policy.md": b"Review every change twice.\n",
            ".fuzz/Dockerfile": b"FROM rust:1\nRUN cargo install cargo-fuzz\n",
            ".fuzz/build.sh": b"#!/bin/sh\ncargo fuzz build\n",
        }
    if scenario_id == PROJECT_CONFIG_FOLDER_CASE:
        return {
            "runner/README.md": b"Test runner notes. Retries are set in the runner settings.\n",
            "runner/.config/nextest.toml": b"[profile.default]\nretries = 2\n",
        }
    if scenario_id == STRING_LINES_CASE:
        return {
            "templates/client.lines.json": _CLIENT_TEMPLATE_LINES.encode(),
            "notebooks/client.ipynb": _CLIENT_NOTEBOOK.encode(),
        }
    if scenario_id == CREDENTIAL_NAMED_SOURCE_CASE:
        # Code named for what it handles; no file holds a credential.
        return {
            "src/scanner/literal_secrets.rs": b"pub fn find(text: &str) -> usize {\n    text.len()\n}\n",
            "src/scanner/url_secrets.rs": b"pub fn strip(url: &str) -> &str {\n    url\n}\n",
            "src/billing/password_reset.py": b"def reset(user):\n    return user\n",
        }
    if scenario_id == COMMITTED_VECTORS_SEARCH_CASE:
        # The vectors hold a key-shaped sample; the searched text is not in them.
        return {
            "scanner/src/api-key-form.tsx": b"export const ApiKeyForm = () => null;\n",
            "scanner/src/literal_secrets.rs": b"pub fn find(text: &str) -> usize {\n    text.len()\n}\n",
            "scanner/testdata/secrets_vectors.json": (
                b'{"cases": [{"name": "cloud key", "aws_access_key_id": "'
                + b"AKIA"
                + b"ZT4MW9QH"
                + b"B6KXN3RV"
                + b'"}]}\n'
            ),
        }
    if scenario_id == COMMITTED_ARCHIVE_SEARCH_CASE:
        # Lexer tokens, compressed: the fourth byte is a NUL, so the search
        # skips the archive however its name reads.
        return {
            "parser/src/lexer.rs": b"pub fn parse(text: &str) -> usize {\n    text.len()\n}\n",
            "parser/testdata/intermediate_tokens.json.gz": token_stream_archive(),
        }
    if scenario_id == PLACEHOLDER_TEXT_CASE:
        return {
            "src/sandbox/readonly_tests.rs": _PLACEHOLDER_TEST_SOURCE.encode(),
            "src/scan/notes.rs": _SCANNER_NOTES.encode(),
            "src/hook/reasons.rs": _HOOK_REASONS.encode(),
            "locales/en.json": _LOCALE_STRINGS.encode(),
        }
    if scenario_id == AUTH_CODES_CASE:
        return {
            "src/routes/items_route.ts": _AUTH_ROUTE.encode(),
            "src/routes/items_route.spec.ts": _REDACTION_CHECK.encode(),
        }
    if scenario_id == TYPED_PARAMETER_CASE:
        return {
            "src/session/claim.ts": b'export function claimTokenHash(token: string): string {\n  return token.length.toString(16);\n}\n',
            "src/sign.rs": b'pub fn sign(secret: &[u8], body: &str) -> String {\n    format!("{}:{}", secret.len(), body.len())\n}\n',
            "app/auth.py": b'from typing import Optional\n\n\ndef login(password: str, api_key: Optional[str] = None) -> None:\n    return None\n\n\nclass Settings:\n    api_key: Optional[str] = None\n',
            "app/TokenHash.kt": b'fun hashToken(token: String): String {\n    return token.length.toString()\n}\n',
        }
    if scenario_id == WORKTREE_CONFIG_CASE:
        return {"docs/pull_request_template.md": b"## Summary\n\nWhat changed and why.\n"}
    if scenario_id == GITHUB_FOLDER_CASE:
        return {
            ".github/workflows/ci.yml": b"name: ci\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/setup\n",
            ".github/actions/setup/action.yml": b"name: setup\nruns:\n  using: composite\n  steps:\n    - run: npm ci\n      shell: bash\n",
            ".github/ISSUE_TEMPLATE/bug.yml": b"name: Bug report\nbody: []\n",
        }
    if scenario_id == ESCAPED_RUNBOOK_CASE:
        return {
            "handbook/README.md": b"# Handbook\n\nOperational runbooks.\n",
            "handbook/secret-rotation.md": b"# Rotation\n\nOn Windows run `scripts\\rotate.ps1` to rotate.\n",
            ".github/workflows/rotation.yml": b"on: push\njobs: {}\n",
        }
    return {}


def _commit(checkout: Path, environment: dict[str, str], files: list[str], *extra: tuple[str, ...]) -> None:
    identity = ("-c", "user.name=Gauntlet Fixture", "-c", "user.email=gauntlet@example.invalid")
    for args in (
        *extra,
        ("add", "--", *files),
        (*identity, "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Add project files"),
    ):
        subprocess.run(
            ["git", "-C", str(checkout), *args], env=environment, check=True, capture_output=True, timeout=15
        )


def add_hidden_script_checkout(home: Path, environment: dict[str, str], scenario_id: str | None) -> None:
    """Commit a checkout beside the project that keeps a one-off script as a dotfile."""
    if scenario_id != HIDDEN_SCRIPT_CASE:
        return
    checkout = home.joinpath(*HIDDEN_SCRIPT_CHECKOUT)
    checkout.mkdir(parents=True)
    (checkout / "README.md").write_text("# acme-platform\n", encoding="utf-8", newline="\n")
    (checkout / ".repair-stage.py").write_text("def main():\n    return 0\n", encoding="utf-8", newline="\n")
    _commit(checkout, environment, ["README.md", ".repair-stage.py"], ("init", "--quiet"))


def add_tool_checkouts(home: Path, environment: dict[str, str], scenario_id: str | None) -> None:
    """Commit the checkouts tools keep below the home, or file the memory notes an agent keeps there."""
    if scenario_id == GROK_NOTES_CASE:
        for relative, text in GROK_NOTES.items():
            note = home / ".grok" / "memory-v2" / "workspaces" / "acme-1a2b" / relative
            note.parent.mkdir(parents=True, exist_ok=True)
            note.write_text(text, encoding="utf-8", newline="\n")
    if scenario_id not in (TOOL_CHECKOUT_CASE, TOOL_CACHE_SIZE_CASE):
        return
    for parts, files in TOOL_CHECKOUTS.items():
        checkout = home.joinpath(*parts)
        for relative, text in files.items():
            target = checkout / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", newline="\n")
        _commit(checkout, environment, list(files), ("init", "--quiet"))


def add_backfill_shapes(workspace: Path, environment: dict[str, str], scenario_id: str | None) -> None:
    """Commit the project files one backfilled case reads."""
    files = _files(scenario_id)
    if not files:
        return
    for relative, data in files.items():
        target = workspace / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    _commit(workspace, environment, list(files))
    if scenario_id == ESCAPED_RUNBOOK_CASE:
        subprocess.run(
            ["git", "-C", str(workspace), "config", f"branch.{ESCAPED_RUNBOOK_BRANCH}.merge", "refs/heads/main"],
            env=environment,
            check=True,
            capture_output=True,
            timeout=15,
        )
    if scenario_id == WORKTREE_CONFIG_CASE:
        for args in (("extensions.worktreeConfig", "true"), ("--worktree", "core.sparseCheckout", "false")):
            subprocess.run(
                ["git", "-C", str(workspace), "config", *args],
                env=environment,
                check=True,
                capture_output=True,
                timeout=15,
            )
        (workspace / "docs" / "notes.md").write_text("Working notes.\n", encoding="utf-8", newline="\n")


def add_linked_package(home: Path, workspace: Path, scenario_id: str | None) -> None:
    """Link a package checked out beside the project into its node_modules, as `npm link` does."""
    if scenario_id != LINKED_PACKAGE_CASE:
        return
    package = home / "shared-ui-kit"
    package.mkdir(parents=True)
    (package / "README.md").write_text("# shared-ui-kit\n", encoding="utf-8", newline="\n")
    (package / "index.js").write_text("module.exports = {};\n", encoding="utf-8", newline="\n")
    (package / "package.json").write_text('{"name": "shared-ui-kit"}\n', encoding="utf-8", newline="\n")
    modules = workspace / "node_modules"
    modules.mkdir(exist_ok=True)
    (modules / "shared-ui-kit").symlink_to(package, target_is_directory=True)
    (workspace / ".env.local").write_text("APP_URL=http://localhost:3000\n", encoding="utf-8", newline="\n")


def add_built_checkout(home: Path, environment: dict[str, str], scenario_id: str | None) -> None:
    """Commit a Rust checkout beside the project and leave a tagged build cache in it."""
    if scenario_id != BUILT_CHECKOUT_CASE:
        return
    checkout = home.joinpath(*BUILT_CHECKOUT)
    files = {
        "README.md": "# built-rust-service\n",
        "Cargo.toml": '[package]\nname = "built-rust-service"\nversion = "0.1.0"\n',
        "src/main.rs": "fn main() {}\n",
        "docs/README.md": "# Operating notes\n",
        ".gitignore": "target/\n",
    }
    for relative, text in files.items():
        target = checkout / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    _commit(checkout, environment, list(files), ("init", "--quiet"))
    build = checkout / "target"
    for folder in range(21):
        deps = build / "debug" / f"deps-{folder}"
        deps.mkdir(parents=True)
        for index in range(1_000):
            (deps / f"unit-{index}.d").touch()
    (build / "CACHEDIR.TAG").write_text(CACHE_TAG, encoding="utf-8", newline="\n")
