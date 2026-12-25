"""Publish a signed release proposal without replacing concurrent branch updates."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

BRANCH = "dispat--main"
FILES = ("CHANGELOG.md", "pyproject.toml", "src/codex_plugin_scanner/version.py", "uv.lock")


def api(endpoint: str, *, method: str = "GET", **data):
    command = ["gh", "api", "--method", method, f"repos/{os.environ['GITHUB_REPOSITORY']}/{endpoint}"]
    # The release API retry wrapper needs a file it can reopen on retries.
    with tempfile.TemporaryDirectory() as directory:
        if data:
            payload = Path(directory) / "request.json"
            payload.write_text(json.dumps(data), encoding="utf-8")
            command.extend(["--input", str(payload)])
        return json.loads(subprocess.check_output(command, text=True))


def propose(base: str, version: str) -> None:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Expected a stable version")
    ref = f"refs/heads/{BRANCH}"
    owner = os.environ["GITHUB_REPOSITORY_OWNER"]
    pulls = api(f"pulls?state=open&base=main&head={owner}:{BRANCH}")
    refs = api(f"git/matching-refs/heads/{BRANCH}")
    previous = next((row["object"]["sha"] for row in refs if row["ref"] == ref), None)
    if len(pulls) > 1 or (pulls and pulls[0]["head"]["sha"] != previous):
        raise ValueError("Release branch changed during lookup")
    parents = [base]
    if previous:
        head = api(f"commits/{previous}")
        commit = head["commit"]
        if not (
            (head.get("author") or {}).get("type") == "Bot"
            and commit["verification"]["verified"]
            and re.fullmatch(r"chore\(release\): [0-9]+\.[0-9]+\.[0-9]+\n\nDispat proposal", commit["message"].strip())
        ):
            print("Keeping the manual release branch intact.")
            return
        # The old proposal is a parent, so GitHub can enforce fast-forward only.
        # After a normal merge it is already reachable from the new base.
        if api(f"compare/{previous}...{base}")["status"] not in {"ahead", "identical"}:
            parents.append(previous)

    if api("commits/main")["sha"] != base:
        print("A newer main run will refresh the release.")
        return
    title = f"chore(release): {version}"
    files = [
        {"path": path, "mode": "100644", "type": "blob", "content": Path(path).read_text(encoding="utf-8")}
        for path in FILES
    ]
    base_tree = subprocess.check_output(["git", "rev-parse", f"{base}^{{tree}}"], text=True).strip()
    tree = api("git/trees", method="POST", base_tree=base_tree, tree=files)
    proposal = api(
        "git/commits", method="POST", message=f"{title}\n\nDispat proposal", tree=tree["sha"], parents=parents
    )
    if not proposal["verification"]["verified"]:
        raise ValueError("GitHub did not sign the proposed release commit")
    if previous:
        api(f"git/refs/heads/{BRANCH}", method="PATCH", sha=proposal["sha"], force=False)
    else:
        api("git/refs", method="POST", ref=ref, sha=proposal["sha"])
    if pulls:
        api(f"pulls/{pulls[0]['number']}", method="PATCH", title=title)
    else:
        api(
            "pulls",
            method="POST",
            head=BRANCH,
            base="main",
            title=title,
            body="Release Guard, scanner and both Desktop feeds. Review the changelog and harness coverage.",
        )


if __name__ == "__main__":
    propose(os.environ["GITHUB_SHA"], os.environ["VERSION"])
