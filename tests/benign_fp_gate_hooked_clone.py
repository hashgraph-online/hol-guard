"""A linked worktree of an ``app-portal`` clone whose hooks directory holds a ``post-merge`` hook.

A fast-forward merge of ``origin/main`` runs ``post-merge``, so the same merge
that runs quietly in ``app-portal-fix`` must stay reviewed here. Both are
linked worktrees, which the workspace sandbox cannot take, and both name the
same GitHub ``origin``. The clone points ``core.hooksPath`` at its own hooks
directory, so the hook runs even under a global ``core.hooksPath``.

A second clone points ``core.hooksPath`` at an empty directory under home and
answers Git's credential prompt from a shell function, two settings a
developer keeps in a long-lived checkout's own configuration. Neither reaches
into its worktree, so an ordinary edit there is contained as in
``app-portal-fix``.

A third clone is a main checkout that turns every hook off with
``core.hooksPath = /dev/null``, as scripted and throwaway checkouts often do.
Staging and committing there is contained like in any other checkout.

A fourth clone keeps per-worktree settings (``extensions.worktreeConfig``),
so Git reads ``.git/config.worktree`` beside ``.git/config``. That file
names no helper, so removing a scratch file there is contained too.

Two more clones carry a one-branch fetch refspec. ``git clone --single-branch``
writes the first, which moves only ``origin/main``; the second was edited to
overwrite the local ``release`` branch, so a refresh there stays reviewed.

Five more clones hold a branch checked out from a contributor's fork, whose
remote is the fork's own address. In the first ``main`` is checked out, so a
plain ``git fetch`` reaches ``origin``. In the second the fork's branch is
checked out, as it is in two others, where its name has capital letters or is
also a tag. In the last the address is not on GitHub. All but the first stay
reviewed.

Two others save that address with a sign-in name in front of the host, as
tools that check out a pull request do. One is on GitHub, so a fetch from
``main`` stays quiet. The other only uses GitHub's name to sign in elsewhere,
so it stays reviewed.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

ORIGIN_URL = "https://github.com/example-org/app-portal.git"
CREDENTIAL_HELPER = (
    '!f() { echo "username=x-access-token"; echo "password=$(gh auth token --hostname github.com)"; }; f'
)


def hooked_clone_path(org: Path) -> Path:
    return org.parent / "app-portal-hooked"


def hooked_worktree_path(org: Path) -> Path:
    return org.parent / "app-portal-hooked-fix"


def hooked_cwds(org: Path) -> dict[str, Path]:
    return {
        "org_hooked": hooked_worktree_path(org),
        "org_home_hooks": org.parent / "app-portal-home-hooks-fix",
        "org_null_hooks": org.parent / "app-portal-null-hooks",
        "org_worktree_config": org.parent / "app-portal-worktree-config",
        "org_single_branch": org.parent / "app-portal-single-branch",
        "org_branch_overwrite": org.parent / "app-portal-branch-overwrite",
        "org_fork_branch": org.parent / "app-portal-fork-branch",
        "org_on_fork_branch": org.parent / "app-portal-on-fork-branch",
        "org_on_cased_fork_branch": org.parent / "app-portal-on-cased-fork-branch",
        "org_on_tagged_fork_branch": org.parent / "app-portal-on-tagged-fork-branch",
        "org_other_host_branch": org.parent / "app-portal-other-host-branch",
        "org_signed_in_fork_branch": org.parent / "app-portal-signed-in-fork-branch",
        "org_signed_in_elsewhere_branch": org.parent / "app-portal-signed-in-elsewhere-branch",
        # Folders that hold Git's own data, where an agent may also start.
        "git_folder": org.parent / "app-portal-git-data" / ".git",
        "git_hooks_folder": org.parent / "app-portal-git-data" / ".git" / "hooks",
        "git_refs_folder": org.parent / "app-portal-git-data" / ".git" / "refs" / "heads",
        "git_worktree_folder": org.parent / "app-portal-git-data" / ".git" / "worktrees" / "app-portal-side",
        "git_data_checkout": org.parent / "app-portal-git-data",
        "bare_hooks_folder": org.parent / "app-portal-store" / "hooks",
        "plain_hooks_folder": org.parent / "app-portal-git-data" / "tools" / "hooks",
    }


def write_hooked_clone(org: Path, home: Path, git: Callable[..., str]) -> None:
    clone = hooked_clone_path(org)
    git(home, "clone", "--quiet", str(org / "app-portal"), str(clone), home=home)
    git(clone, "remote", "set-url", "origin", ORIGIN_URL, home=home)
    hooks = clone / ".git" / "hooks"
    hook = hooks / "post-merge"
    hook.write_text("#!/bin/sh\necho merged\n", encoding="utf-8")
    os.chmod(hook, 0o755)
    git(clone, "config", "core.hooksPath", str(hooks), home=home)
    git(clone, "worktree", "add", "--quiet", "-b", "fix/hooked-lane", str(hooked_worktree_path(org)), home=home)
    home_hooks = org.parent / "app-portal-home-hooks"
    git(home, "clone", "--quiet", str(org / "app-portal"), str(home_hooks), home=home)
    git(home_hooks, "remote", "set-url", "origin", ORIGIN_URL, home=home)
    (home / ".app-hooks" / "empty").mkdir(parents=True, exist_ok=True)
    git(home_hooks, "config", "core.hooksPath", "~/.app-hooks/empty", home=home)
    git(home_hooks, "config", "credential.helper", CREDENTIAL_HELPER, home=home)
    worktree = hooked_cwds(org)["org_home_hooks"]
    git(home_hooks, "worktree", "add", "--quiet", "-b", "fix/home-hooks", str(worktree), home=home)
    # `origin/main` moves one commit past the worktree's branch, so the
    # `--ff-only` merge case has something to fast-forward and would run
    # `post-merge` if the hooks folder held one.
    (home_hooks / "CHANGELOG.md").write_text("Upstream entry.\n", encoding="utf-8")
    git(home_hooks, "add", "CHANGELOG.md", home=home)
    git(home_hooks, "commit", "--quiet", "-m", "upstream entry", home=home)
    git(home_hooks, "update-ref", "refs/remotes/origin/main", "HEAD", home=home)
    (worktree / "docs").mkdir()
    (worktree / "docs" / "release-notes.md").write_text("Draft release notes.\n", encoding="utf-8")
    null_hooks = hooked_cwds(org)["org_null_hooks"]
    git(home, "clone", "--quiet", str(org / "app-portal"), str(null_hooks), home=home)
    git(null_hooks, "remote", "set-url", "origin", ORIGIN_URL, home=home)
    git(null_hooks, "config", "core.hooksPath", "/dev/null", home=home)
    (null_hooks / "docs").mkdir(exist_ok=True)
    (null_hooks / "docs" / "notes.md").write_text("Working notes.\n", encoding="utf-8")
    worktree_config = hooked_cwds(org)["org_worktree_config"]
    git(home, "clone", "--quiet", str(org / "app-portal"), str(worktree_config), home=home)
    git(worktree_config, "remote", "set-url", "origin", ORIGIN_URL, home=home)
    git(worktree_config, "config", "extensions.worktreeConfig", "true", home=home)
    git(worktree_config, "config", "--worktree", "core.sparseCheckout", "false", home=home)
    (worktree_config / "docs").mkdir(exist_ok=True)
    (worktree_config / "docs" / "notes.md").write_text("Working notes.\n", encoding="utf-8")
    for name, refspec in (
        ("org_single_branch", "+refs/heads/main:refs/remotes/origin/main"),
        ("org_branch_overwrite", "+refs/heads/main:refs/heads/release"),
    ):
        one_branch = hooked_cwds(org)[name]
        git(home, "clone", "--quiet", str(org / "app-portal"), str(one_branch), home=home)
        git(one_branch, "remote", "set-url", "origin", ORIGIN_URL, home=home)
        git(one_branch, "config", "--replace-all", "remote.origin.fetch", refspec, home=home)
    fork_url = "https://github.com/example-contributor/app-portal.git"
    for name, branch, remote in (
        ("org_fork_branch", "fork-topic", fork_url),
        ("org_on_fork_branch", "fork-topic", fork_url),
        ("org_on_cased_fork_branch", "Fork-Topic", fork_url),
        ("org_on_tagged_fork_branch", "fork-topic", fork_url),
        ("org_other_host_branch", "fork-topic", "https://example.invalid/app-portal.git"),
        ("org_signed_in_fork_branch", "fork-topic", fork_url.replace("//", "//example-contributor:placeholder@")),
        ("org_signed_in_elsewhere_branch", "fork-topic", "https://github.com@example.invalid/example/app-portal.git"),
    ):
        forked = hooked_cwds(org)[name]
        git(home, "clone", "--quiet", str(org / "app-portal"), str(forked), home=home)
        git(forked, "remote", "set-url", "origin", ORIGIN_URL, home=home)
        git(forked, "branch", "--quiet", branch, home=home)
        git(forked, "config", f"branch.{branch}.remote", remote, home=home)
        git(forked, "config", f"branch.{branch}.merge", "refs/heads/topic", home=home)
        if name == "org_on_tagged_fork_branch":
            git(forked, "tag", branch, home=home)
        if "_on_" in name:
            git(forked, "symbolic-ref", "HEAD", f"refs/heads/{branch}", home=home)
    git_data = hooked_cwds(org)["git_folder"].parent
    store = hooked_cwds(org)["bare_hooks_folder"].parent
    git(home, "clone", "--quiet", str(org / "app-portal"), str(git_data), home=home)
    git(home, "clone", "--quiet", "--bare", str(org / "app-portal"), str(store), home=home)
    git(git_data, "worktree", "add", "--quiet", "-b", "side", str(git_data.parent / "app-portal-side"), home=home)
    for name in ("git_hooks_folder", "bare_hooks_folder", "plain_hooks_folder"):
        hooks = hooked_cwds(org)[name]
        hooks.mkdir(parents=True, exist_ok=True)
        hook = hooks / "post-merge"
        hook.write_text("#!/bin/sh\necho merged\n", encoding="utf-8")
        os.chmod(hook, 0o755)
        (hooks / "prepare.sh").write_text("cp post-merge post-checkout\n", encoding="utf-8")
        (hooks / "Makefile").write_text("hook:\n\tcp post-merge post-checkout\n", encoding="utf-8")
