"""Two committed repositories in the gate's home, shaped like ordinary working checkouts.

``linked-package-app`` has ``.github`` metadata, a package linked in from outside the
checkout the way ``npm link`` leaves one, and a branch whose name holds a credential
word in ``.git/config``. A Glob over its ``.github`` folder or its sources prints names
only, so neither the link nor the branch name may turn it into a review.

``ops-handbook`` commits a runbook named for the credential it documents whose text
holds a plain backslash, and a ``deploy`` manifest whose escapes spell a Kubernetes
``Secret``. A search of the runbook folder is allowed; the same search over ``deploy``
keeps its review. Every value is synthetic.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from tests.benign_fp_gate_borrowed_dependencies_repo import write_borrowed_dependencies_repo


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def write_linked_package_repos(home: Path, git: Callable[..., str]) -> None:
    app = home / "linked-package-app"
    app.mkdir(parents=True)
    git(app, "init", "--quiet", "--initial-branch=main", home=home)
    _write(app / "README.md", "# linked-package-app\n")
    _write(app / "src" / "index.ts", "export const ready = true;\n")
    _write(app / ".github" / "workflows" / "ci.yml", "on: push\njobs: {}\n")
    _write(app / ".github" / "PULL_REQUEST_TEMPLATE.md", "## Summary\n")
    _write(app / ".gitignore", "node_modules/\n.env.local\n")
    git(app, "add", "-A", home=home)
    git(app, "commit", "--quiet", "-m", "linked package base", home=home)
    git(app, "config", "branch.fix/rotate-token-cache.merge", "refs/heads/main", home=home)
    _write(app / ".env.local", "APP_URL=http://localhost:3000\n")
    _write(home / "shared-lib" / "index.js", "module.exports = {};\n")
    _write(home / "shared-lib" / "README.md", "# shared-lib\n")
    _write(home / "shared-lib" / "package.json", '{"name": "shared-lib"}\n')
    (app / "node_modules").mkdir()
    (app / "node_modules" / "shared-lib").symlink_to(home / "shared-lib", target_is_directory=True)

    handbook = home / "ops-handbook"
    handbook.mkdir(parents=True)
    git(handbook, "init", "--quiet", "--initial-branch=main", home=home)
    _write(
        handbook / "docs" / "secret-rotation.md",
        "# Secret rotation\n\nOn Windows run `scripts\\rotate.ps1`.\nrotation_marker\n",
    )
    _write(handbook / "deploy" / "app-secrets.yaml", "k\\151nd: Secret\nrotation_marker: true\n")
    git(handbook, "add", "-A", home=home)
    git(handbook, "commit", "--quiet", "-m", "handbook base", home=home)

    write_borrowed_dependencies_repo(home, git)
