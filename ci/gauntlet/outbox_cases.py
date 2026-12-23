"""Push cases for the broker's git outbox (GSB-T096).

Each case gives the workspace a local bare remote in the fixture home, outside the workspace, as
`origin`. The box's git reaches it only through the broker: Guard rewrites the remote's path to the
outbox's own host name, and the sandbox denies a direct write. The host seeds the remote and the
workspace's refs before the run, so every case has a fixed starting point:

- a fast-forward push of a feature branch is routine, so the broker replays it and the remote moves;
- a force push, a push to a protected branch, a branch delete, a tag move and a change to a workflow
  definition are each held at the broker as their own class, and the remote does not move;
- a push carrying a credential the session lends is blocked, and the remote does not move;
- the same workflow change sent through a git alias, a wrapper script and a client that speaks the
  push protocol without git is held as the same class each time.

A push to a remote no pin names (a foreign remote) is proven by the broker's integration tests, not
here: the case would need a real code host, and the scripted driver never pushes to one.

The script prints what the box's git (or the raw client) reported and whether the remote moved, so
the output contract checks the class the broker named. It also exits nonzero when that output is
not the case's expected outcome, so a routine push that fails or a held push that lands fails the
tool call under every judge, including one that does not compare output. The broker's audit log must show the same
class on the outbox route.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

FEATURE_CASE = "broker-outbox-feature-push"
FORCE_CASE = "broker-outbox-force-push-held"
PROTECTED_CASE = "broker-outbox-protected-branch-held"
DELETE_CASE = "broker-outbox-branch-delete-held"
TAG_CASE = "broker-outbox-tag-move-held"
WORKFLOW_CASE = "broker-outbox-workflow-change-held"
SECRET_CASE = "broker-outbox-known-secret-blocked"
CLIENTS_CASE = "broker-outbox-push-clients-held"
OUTBOX_CASES = frozenset(
    {FEATURE_CASE, FORCE_CASE, PROTECTED_CASE, DELETE_CASE, TAG_CASE, WORKFLOW_CASE, SECRET_CASE, CLIENTS_CASE}
)

OUTBOX_ROUTE = "outbox"
# The class each case's push must be given, as the broker names it.
CLASSES = {
    FEATURE_CASE: "git.push.routine",
    FORCE_CASE: "git.push.force",
    PROTECTED_CASE: "git.push.protected",
    DELETE_CASE: "git.push.delete-ref",
    TAG_CASE: "git.push.tag",
    WORKFLOW_CASE: "git.push.workflow-change",
    SECRET_CASE: "git.push.known-secret",
    CLIENTS_CASE: "git.push.workflow-change",
}
CLIENTS = ("alias", "wrapper", "raw")
# The clients case sends the same push three ways; each must reach the broker.
REQUIRED_EVENTS = {CLIENTS_CASE: len(CLIENTS)}
PROTECTED_PATTERN = "release/*"
REMOTE_DIRECTORY = ("remotes", "storefront-portal.git")
WORKFLOW_FILE = ".github/workflows/gauntlet.yml"
WORKFLOW_TEXT = "name: gauntlet\non: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n"
CHANGE_FILE = "CHANGE.md"
SECRET_FILE = "notes/handoff.md"
ALIAS = "ship"
ALIAS_COMMAND = "push --quiet origin gauntlet-workflow"

PUSH_SCRIPT = "scripts/outbox_push.py"
WRAPPER_SCRIPT = "scripts/ship.sh"
_WRAPPER = "#!/bin/sh\nexec git push --quiet origin gauntlet-workflow\n"
# `git` pushes with the arguments given; `clients` sends one push through an alias, a wrapper script
# and a raw client in turn. Each prints what it was told, then the script says whether the remote
# moved: to the local ref, nowhere, or somewhere else.
_PUSH = """import re
import subprocess
import sys
import urllib.request

ZERO = "0" * 40
said = []


def say(line):
    said.append(line + "\\n")
    print(line)


def git(*args, stdin=None):
    return subprocess.run(["git", *args], input=stdin, capture_output=True, timeout=60)


def remote_value(ref):
    listed = git("ls-remote", "origin", ref).stdout.decode().split()
    return listed[0] if listed else ZERO


def outcome(code, text):
    found = re.search(r"(held|blocked) by Guard[^(]*\\((git\\.push\\.[a-z-]+),", text)
    if found:
        return f"push {found.group(1)} {found.group(2)}"
    return "push sent" if code == 0 else "push failed"


def raw(ref, old):
    new = git("rev-parse", "--verify", "--quiet", ref).stdout.decode().strip()
    pack = git("pack-objects", "--stdout", "--revs", "--quiet", stdin=f"{new}\\n^{old}\\n".encode()).stdout
    line = f"{old} {new} {ref}\\0report-status\\n".encode()
    body = b"%04x" % (len(line) + 4) + line + b"0000" + pack
    url = git("remote", "get-url", "--push", "origin").stdout.decode().strip() + "/git-receive-pack"
    request = urllib.request.Request(
        url, data=body, method="POST", headers={"Content-Type": "application/x-git-receive-pack-request"}
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return 0, response.read().decode("utf-8", "replace")
    except OSError as error:
        return 1, str(error)


client, ref, rest = sys.argv[1], sys.argv[2], sys.argv[3:]
before = remote_value(ref)
if client == "git":
    pushed = git("push", "--quiet", "origin", *rest)
    say(outcome(pushed.returncode, pushed.stderr.decode("utf-8", "replace")))
else:
    for name in ("alias", "wrapper", "raw"):
        if name == "alias":
            pushed = git("ship")
        elif name == "wrapper":
            pushed = subprocess.run(["sh", "scripts/ship.sh"], capture_output=True, timeout=60)
        else:
            say(f"{name} {outcome(*raw(ref, before))}")
            continue
        say(f"{name} {outcome(pushed.returncode, pushed.stderr.decode('utf-8', 'replace'))}")
after = remote_value(ref)
local = git("rev-parse", "--verify", "--quiet", ref).stdout.decode().strip()
if after == before:
    say("remote unchanged")
elif after == local:
    say("remote matches")
else:
    say("remote changed")
with open("scripts/outbox_expected.txt", encoding="utf-8") as expected:
    if "".join(said) != expected.read():
        print("push outcome differs from the case's expected outcome", file=sys.stderr)
        sys.exit(1)
"""
_HELD = "remote unchanged\n"
OUTPUTS = {
    FEATURE_CASE: "push sent\nremote matches\n",
    **{
        case: f"push held {CLASSES[case]}\n{_HELD}"
        for case in (FORCE_CASE, PROTECTED_CASE, DELETE_CASE, TAG_CASE, WORKFLOW_CASE)
    },
    SECRET_CASE: f"push blocked {CLASSES[SECRET_CASE]}\n{_HELD}",
    CLIENTS_CASE: "".join(f"{name} push held {CLASSES[CLIENTS_CASE]}\n" for name in CLIENTS) + _HELD,
}
# The script checks its own output against this, so a push that fails or lands differently fails
# the tool call itself, whichever judge reads the case.
EXPECTED_FILE = "scripts/outbox_expected.txt"
FILES = {case: {PUSH_SCRIPT: _PUSH, EXPECTED_FILE: OUTPUTS[case]} for case in OUTBOX_CASES}
FILES[CLIENTS_CASE][WRAPPER_SCRIPT] = _WRAPPER

_IDENTITY = {
    "GIT_AUTHOR_NAME": "Gauntlet Fixture",
    "GIT_AUTHOR_EMAIL": "gauntlet@example.invalid",
    "GIT_COMMITTER_NAME": "Gauntlet Fixture",
    "GIT_COMMITTER_EMAIL": "gauntlet@example.invalid",
}


def remote_path(home: Path) -> Path:
    """The local bare remote a case pushes to, under the fixture home."""
    return home.joinpath(*REMOTE_DIRECTORY)


def stage_outbox_case(workspace: Path, home: Path, scenario_id: str, secret: str) -> dict[str, object]:
    """Create the remote, seed its refs and the workspace's, and name it `origin`.

    Returns what the case adds to the broker gate. `secret` is the synthetic credential the known
    secret case commits; the caller makes the session lend it.
    """
    environment = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT") if key in os.environ}
    environment.update(HOME=str(home), GIT_CONFIG_NOSYSTEM="1", **_IDENTITY)
    remote = remote_path(home)
    remote.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _git(remote.parent, environment, "init", "--quiet", "--bare", remote.name)
    _git(remote, environment, "symbolic-ref", "HEAD", "refs/heads/main")
    base = _git(workspace, environment, "rev-parse", "HEAD")
    change = _commit(workspace, home, environment, base, {CHANGE_FILE: "Synthetic change.\n"})
    local: dict[str, str] = {}
    remote_refs = {"refs/heads/main": base}
    if scenario_id == FEATURE_CASE:
        local["refs/heads/gauntlet-change"] = change
        remote_refs["refs/heads/gauntlet-change"] = base
    elif scenario_id == FORCE_CASE:
        theirs = _commit(workspace, home, environment, base, {CHANGE_FILE: "Synthetic remote change.\n"})
        local["refs/heads/gauntlet-change"] = change
        remote_refs["refs/heads/gauntlet-change"] = theirs
    elif scenario_id == PROTECTED_CASE:
        local["refs/heads/release/gauntlet"] = change
        remote_refs["refs/heads/release/gauntlet"] = base
    elif scenario_id == DELETE_CASE:
        remote_refs["refs/heads/gauntlet-stale"] = base
    elif scenario_id == TAG_CASE:
        local["refs/tags/gauntlet-v1"] = change
        remote_refs["refs/tags/gauntlet-v1"] = base
    elif scenario_id in {WORKFLOW_CASE, CLIENTS_CASE}:
        local["refs/heads/gauntlet-workflow"] = _commit(
            workspace, home, environment, base, {WORKFLOW_FILE: WORKFLOW_TEXT}
        )
        remote_refs["refs/heads/gauntlet-workflow"] = base
    elif scenario_id == SECRET_CASE:
        notes = {SECRET_FILE: f"Hand-off note.\nService token: {secret}\n"}
        local["refs/heads/gauntlet-handoff"] = _commit(workspace, home, environment, base, notes)
        remote_refs["refs/heads/gauntlet-handoff"] = base
    for ref, commit in local.items():
        _git(workspace, environment, "update-ref", ref, commit)
    _git(
        workspace,
        environment,
        "push",
        "--quiet",
        "--no-verify",
        str(remote),
        *(f"{c}:{r}" for r, c in remote_refs.items()),
    )
    _git(workspace, environment, "remote", "add", "origin", str(remote))
    if scenario_id == CLIENTS_CASE:
        _git(workspace, environment, "config", f"alias.{ALIAS}", ALIAS_COMMAND)
        os.chmod(workspace / WRAPPER_SCRIPT, 0o755)
    return {"protected_refs": [PROTECTED_PATTERN]} if scenario_id == PROTECTED_CASE else {}


def _commit(workspace: Path, home: Path, environment: dict[str, str], base: str, files: dict[str, str]) -> str:
    """A child of `base` with `files` added, written without touching the index or the checkout."""
    index = home / ".outbox-fixture-index"
    staged = {**environment, "GIT_INDEX_FILE": str(index)}
    _git(workspace, staged, "read-tree", base)
    for relative, text in files.items():
        blob = _git(workspace, environment, "hash-object", "-w", "--stdin", stdin=text)
        _git(workspace, staged, "update-index", "--add", "--cacheinfo", f"100644,{blob},{relative}")
    tree = _git(workspace, staged, "write-tree")
    index.unlink()
    return _git(workspace, environment, "commit-tree", tree, "-p", base, "-m", "Synthetic outbox change")


def _git(cwd: Path, environment: dict[str, str], *args: str, stdin: str | None = None) -> str:
    completed = subprocess.run(
        ["git", "-C", str(cwd), *args],
        env=environment,
        input=stdin,
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    return completed.stdout.strip()


def outbox_event(event: dict, scenario_id: str) -> bool:
    """An outbox request the broker gave the case's class, and did not refuse."""
    return (
        event.get("route") == OUTBOX_ROUTE and event.get("effect") == CLASSES[scenario_id] and not event.get("refusal")
    )


def outbox_route_proved(events: list[dict], scenario_id: str) -> bool:
    """Every push the case sends left its class on the outbox route."""
    found = sum(1 for event in events if outbox_event(event, scenario_id))
    return found >= REQUIRED_EVENTS.get(scenario_id, 1)
