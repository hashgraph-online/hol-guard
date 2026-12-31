"""Synthetic, sanitized workspace for the per-PR benign false-positive gate.

Everything lives under one temporary root. Nothing here references a real user
path, private repository, or network host. The layout deliberately mirrors the
shapes that real agent sessions run in and that a bare ``git init`` fixture
never exercises:

* a parent repository that contains an untracked nested child repository;
* a linked worktree of the parent, used as the working directory;
* a global gitconfig with ``filter.lfs.*`` in the fixture HOME;
* a project skill document, a ``[slug]`` route directory and a file whose name
  resembles a credential workflow but is ordinary source;
* a second repository with a tracked gitlink plus a filter attribute, the one
  git shape that must keep requiring review;
* repositories below HOME in a parent directory that is not itself a
  repository (``~/Code/org/app-portal`` and ``~/Code/org/service-api``), each
  with ``.github`` metadata, the layout agents use when they search a child
  repository by absolute path or inspect a sibling with ``git -C``;
* a linked worktree of ``app-portal`` beside the ``org`` directory on a feature branch whose
  ``origin`` is a hosted remote, and plan notes under a HOME dot directory: the shape of a session
  started in a non-repository parent directory that works in an external worktree;
* an installed, gitignored ``node_modules`` in the working directory with the
  project's locked CLI packages, so a runner such as ``npx`` resolves to a
  content-hashed local binary instead of a registry fetch;
* connectors that need setup: a ``lanectl`` CLI in ``~/.local/bin`` with a ``~/.lanectl``
  state directory, and a Codex MCP config with a stdio and a remote server;
* the rest of a working project's toolchain in that same directory: the type
  checker, linter, formatter and task runner npm links into ``node_modules``,
  a ``.venv`` holding the console scripts ``uv sync`` installs, and the
  ``Makefile``, ``go.mod`` and ``Cargo.toml`` entry points. A real checkout is
  rarely all of these at once, but each is a command shape agents run dozens of
  times an hour, and none of them is interesting enough to review;
* every ``${HOME}``, ``${PRIVATE_TMP}`` and ``${WORKTREE}`` path a benign case
  names, derived from the cases by ``tests.benign_fp_gate_paths`` so a mined case
  reads a path that exists. Credential-looking names are never created.
"""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from tests.benign_fp_gate_browser_checks import browser_checks_path, drifted_browser_checks_path
from tests.benign_fp_gate_claude_outputs import claude_project_path, qoder_outputs_path
from tests.benign_fp_gate_cursor_project import cursor_project_path
from tests.benign_fp_gate_developer_checkout import head_commit
from tests.benign_fp_gate_feature_app import feature_app_path
from tests.benign_fp_gate_home_tree import untracked_filter_app_path, uv_venv_checkout_path
from tests.benign_fp_gate_hooked_clone import hooked_cwds
from tests.benign_fp_gate_linked_sources import linked_sources_path
from tests.benign_fp_gate_linked_venv import linked_venv_path, unlisted_venv_path, unlisted_venv_repo_path
from tests.benign_fp_gate_name_lists import name_lists_path
from tests.benign_fp_gate_service_names import service_checkout_paths, service_tokens
from tests.benign_fp_gate_stale_lockfile import stale_lockfile_app_path


def account_home() -> Path:
    """The home the password database names, or the process home without one."""
    try:
        import pwd
    except ImportError:
        return Path.home()
    return Path(os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir))


def _below_account_home(path: Path) -> str:
    """``path`` relative to the home the password database names."""
    if os.name == "nt":
        return str(path)
    return os.path.relpath(path, account_home())


@dataclass(frozen=True)
class BenignFixture:
    root: Path
    home: Path
    parent: Path
    worktree: Path
    nested: Path
    gitlink_repo: Path
    guard_home: Path
    private_tmp: Path
    tmp_worktree: Path
    org: Path
    tmp_org: Path
    scratch: Path
    stage: Path
    # The same worktree named through a linked ancestor, as a macOS host spells
    # any `/tmp` checkout: `/tmp` resolves to `/private/tmp`.
    linked_worktree: Path
    # A linked worktree in the per-user temporary directory ``$TMPDIR`` names:
    # below ``/private/var/folders`` on macOS, ``/tmp`` elsewhere.
    user_tmp_worktree: Path

    def cleanup(self) -> None:
        """Remove the directories this fixture created outside its own root."""
        shutil.rmtree(self.private_tmp, ignore_errors=True)
        if sys.platform == "darwin":
            shutil.rmtree(self.worktree.parent, ignore_errors=True)
        shutil.rmtree(self.postgres_run, ignore_errors=True)
        shutil.rmtree(f"{self.private_tmp}-named", ignore_errors=True)
        shutil.rmtree(self.contained_requests, ignore_errors=True)
        shutil.rmtree(self.tmp_worktree.parent, ignore_errors=True)
        shutil.rmtree(self.user_tmp_worktree.parent, ignore_errors=True)
        shutil.rmtree(self.tmp_org.parent, ignore_errors=True)
        shutil.rmtree(self.scratch, ignore_errors=True)
        shutil.rmtree(self.stage, ignore_errors=True)
        self.scratch_copy.unlink(missing_ok=True)
        self.scratch_patch.unlink(missing_ok=True)
        self.scratch_script.unlink(missing_ok=True)
        for path in self.scratch_data_files():
            path.unlink(missing_ok=True)

    def scratch_data_files(self) -> dict[Path, str]:
        """A check script and its data file written straight in /tmp beside the scratch leaf."""
        return {
            Path(f"{self.scratch}-rows.json"): '{"rows": [1, 2, 3]}\n',
            Path(f"{self.scratch}-count.py"): (
                "import json, sys\nsource = open(sys.argv[1]) if len(sys.argv) > 1 else sys.stdin\n"
                'print(len(json.load(source)["rows"]))\n'
            ),
        }

    @property
    def scratch_script(self) -> Path:
        return Path(f"{self.scratch}-listing.sh")

    @property
    def scratch_patch(self) -> Path:
        """A patch kept straight in /tmp, as agents keep one to check before applying."""
        return Path(f"{self.scratch}-fix.patch")

    @property
    def postgres_run(self) -> Path:
        """A private PostgreSQL socket directory beside the scratch directory, outside every walked tree."""
        return Path(f"{self.private_tmp}-pg")

    @property
    def scratch_copy(self) -> Path:
        """A saved file straight in /tmp, next to the scratch leaf, that a chain may inspect."""
        return Path(f"{self.scratch}-report-main.ts")

    @property
    def contained_requests(self) -> Path:
        """Where routed contained runs write their request files."""
        return self.root / "contained-requests"

    def tokens(self) -> dict[str, str]:
        return {
            "${HOME}": str(self.home),
            # The fixture home as ``~/`` reaches it: below the account home on
            # macOS, the only host that runs the sandbox rows that use it.
            "${ACCOUNT_RELATIVE}": _below_account_home(self.home),
            "${PARENT}": str(self.parent),
            "${WORKTREE}": str(self.worktree),
            "${NESTED}": str(self.nested),
            "${GITLINK_REPO}": str(self.gitlink_repo),
            "${PRIVATE_TMP}": str(self.private_tmp),
            "${PG_RUN}": str(self.postgres_run),
            "${ORG}": str(self.org),
            "${ORG_WT}": str(self.org.parent / "app-portal-fix"),
            "${ORG_CLONE}": str(self.org.parent / "app-portal-clone"),
            "${PORTAL_WEB_HEAD}": head_commit(self.org),
            "${TMP_ORG}": str(self.tmp_org),
            "${USER_TMP_WORKTREE}": str(self.user_tmp_worktree),
            # A linked worktree of the home sibling checkout in the same directory, and
            # the same path as `$TMPDIR` spells it on macOS, through the `/var` root link.
            "${USER_TMP_SIBLING}": str(self.user_tmp_worktree.parent / "sibling"),
            "${USER_TMP_SIBLING_LINK}": str(_root_link_spelling(self.user_tmp_worktree.parent / "sibling")),
            "${TMP_ORG_WT}": str(self.tmp_org.parent / "app-followup"),
            "${TMP_REMOTE}": str(self.tmp_org.parent / "remote" / "app.git"),
            # The live Gauntlet's fixture root and its fresh scratch leaf directly in /tmp.
            "${GAUNTLET_ROOT}": str(self.tmp_org.parent),
            "${SCRATCH}": str(self.scratch),
            "${FEATURE_APP}": str(feature_app_path(self.home)),
            "${HIDDEN_FOLDERS}": str(self.home / "Code" / "parser-kit"),
            # Private directory directly in /tmp holding the files a case stages before its commands.
            "${STAGE}": str(self.stage),
            # Left unresolved on purpose: the link is what the case is about.
            "${LINKED_WORKTREE}": str(self.linked_worktree),
            # Cursor's working-file directory for the session workspace.
            "${CURSOR_PROJECT}": str(cursor_project_path(self.home, self.worktree)),
            # Claude Code's directory for the session workspace; the gate's session is `benign-fp-gate`.
            "${CLAUDE_PROJECT}": str(claude_project_path(self.home, self.worktree)),
            # Qoder's spilled tool output for the session workspace, one folder per session.
            "${QODER_OUTPUTS}": str(qoder_outputs_path(self.home, self.worktree)),
            **service_tokens(self.home),
        }

    def cwd(self, name: str) -> Path:
        return {
            "home": self.home,
            "worktree": self.worktree,
            "worktree_app": self.worktree / "app",
            "parent": self.parent,
            "nested": self.nested,
            "tmp_worktree": self.tmp_worktree,
            "user_tmp_worktree": self.user_tmp_worktree,
            "gitlink_repo": self.gitlink_repo,
            "org": self.org,
            "edge_clone": self.home / "edge-clone",
            "ci_checkout": self.home / "ci-checkout",
            "home_project": self.home / "project",
            "home_project_hooked": self.home / "project-hooked",
            "home_project_hooked_own": self.home / "project-hooked-own",
            # Its `core.hooksPath` names a folder inside the checkout.
            "portal_web": self.org / "portal-web",
            "home_sibling": self.home / "other-project",
            # A checkout whose notes hold lists of file names for `xargs`.
            "name_lists": name_lists_path(self.home),
            # Checkouts with browser test runners installed: one as locked, one not.
            "browser_checks": browser_checks_path(self.home),
            "browser_checks_drifted": drifted_browser_checks_path(self.home),
            # A folder that only holds checkouts: no project marker of its own.
            "code_folder": self.home / "Code",
            "org_app": self.org / "app-portal",
            # The Gauntlet workspace's batch sources, for its rename loops.
            "batch_rename": self.home / "Code" / "batch-rename",
            # The docs folder of a sibling checkout whose design folder commits a design tool's dot-folder.
            "docs_site_docs": self.org / "docs-site" / "docs",
            # The same checkout's tools, one with a project `.config` folder.
            "docs_site_tools": self.org / "docs-site" / "tools",
            "org_wt": self.org.parent / "app-portal-fix",
            "org_clone": self.org.parent / "app-portal-clone",
            **hooked_cwds(self.org),
            **service_checkout_paths(self.home),
            "tmp_org": self.tmp_org,
            "tmp_org_app_alias": self.tmp_org.parent / "org-alias" / "app",
            "org_rebase": self.org.parent / "app-portal-rebase",
            "org_rebase_exec": self.org.parent / "app-portal-rebase-exec",
            "signed_app": self.home / "Code" / "signed" / "app-signed",
            # A checkout whose `.gitignore` re-includes a hidden template, as most application repositories do.
            "ignore_negation": self.home / "Code" / "ignore-rules" / "billing-api",
            # A checkout whose `.gitignore` re-includes a hidden file in a test fixture.
            "fixture_reinclude": self.home / "Code" / "ignore-rules" / "plugin-kit",
            # A checkout whose tests folder holds a second name of its credential file.
            "second_name_app": self.home / "Code" / "chart-kit",
            # A checkout whose committed template leaves its credentials empty.
            "env_template_empty_credentials": self.home / "Code" / "ignore-rules" / "ledger-api",
            # A checkout whose tests folder keeps an environment fixture beside its sources.
            "ledger_service": self.home / "Code" / "ledger-service",
            "credential_named_sources": self.home / "Code" / "scanner-kit",
            # A checkout whose code sits in folders named for a vault feature.
            "program_folders": self.home / "Code" / "vault-tools",
            # A checkout that commits a program under Guard's own command name.
            "guard_named_program": self.home / "Code" / "release-desk",
            # A checkout that commits its notes and fuzz build in hidden folders of its own.
            "hidden_folders": self.home / "Code" / "parser-kit",
            # A checkout that commits gzip test data named for lexer tokens.
            "binary_data_sources": self.home / "Code" / "parser-lab",
            # A checkout whose Cargo configuration hands `rustc` a codegen backend.
            "cargo_codegen_backend": self.home / "Code" / "codegen-lab",
            "feature_app": feature_app_path(self.home),
            "pnpm_monorepo": self.home / "Code" / "acme-platform",
            # A package inside a workspace whose shared type-check base sits at
            # the checkout root, one directory above the run.
            "workspace_package": self.home / "Code" / "atlas-tools" / "packages" / "app",
            # The same workspace's checkout root, where an agent starts before
            # it steps into the package it wants to check.
            "workspace_monorepo": self.home / "Code" / "atlas-tools",
            # The package in that workspace whose base turns on `incremental`,
            # so the same type check writes a build-info file.
            "workspace_incremental_package": self.home / "Code" / "atlas-tools" / "packages" / "tool",
            "stale_lockfile_app": stale_lockfile_app_path(self.home),
            "linked_worktree": self.linked_worktree,
            "linked_sources": linked_sources_path(self.home),
            "uv_venv_app": uv_venv_checkout_path(self.home),  # `.venv/bin/python` links into uv's tree
            # `.venv` package files hard linked from a store, all listed or not.
            "linked_venv": linked_venv_path(self.home),
            "linked_venv_unlisted": unlisted_venv_path(self.home),
            "linked_venv_unlisted_repo": unlisted_venv_repo_path(self.home),
            "untracked_filter_app": untracked_filter_app_path(self.home),
        }[name]


def _root_link_spelling(path: Path) -> Path:
    """`path` written through the macOS `/var` root link, as `$TMPDIR` names it; unchanged elsewhere."""
    private_var = Path("/private/var")
    return Path("/var") / path.relative_to(private_var) if path.is_relative_to(private_var) else path
