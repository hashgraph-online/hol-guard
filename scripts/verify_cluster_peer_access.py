"""Run the native Cluster inbox against an empty profile before testing live delivery."""

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path
from uuid import uuid4


def verify(runtime: Path) -> None:
    peer = {"handle": str(uuid4())}
    chat = {"conversation": str(uuid4()), "project": uuid4().hex + uuid4().hex, "task": str(uuid4())}
    request = {**peer, **chat, "request_id": str(uuid4())}
    actions = {
        "check_inbox": {"profile_id": str(uuid4()), "network_id": "network-" + uuid4().hex},
        "list_teammates": {},
        "set_teammate_access": {**peer, "allow": True},
        "set_teammate_note": {**peer, "task": chat["task"], "local_task": "work-1", "text": "working"},
        "resolve_teammate_task": {**peer, "project": chat["project"], "local_task": "work-1"},
        "ask_teammate": {**request, "text": "request_review"},
        "pending_teammate_questions": chat,
        "check_teammate": request,
        "finish_teammate_question": request,
        "receive_teammate": peer,
        "reply_to_teammate": {**peer, "question_id": str(uuid4()), "text": "needs_changes"},
    }
    with tempfile.TemporaryDirectory() as root:
        home = Path(root) / "guard"
        home.mkdir(mode=0o700)
        config = home / "config.toml"
        config.touch(mode=0o600)
        for enabled, error in (("false", "feature_disabled"), ("true", "network_consent_required")):
            config.write_text(f"experimental_agent_networks_enabled = {enabled}\n", encoding="utf-8")
            for action, fields in actions.items():
                result = subprocess.run(
                    [runtime, "cluster-inbox", "--guard-home", home, "--stdin"],
                    input=json.dumps({"action": action, **fields}),
                    env={**os.environ, "HOME": root, "HOL_GUARD_HOME": str(home)},
                    cwd=root,
                    text=True,
                    capture_output=True,
                    timeout=90,
                    check=False,
                )
                if result.returncode != 1 or json.loads(result.stdout) != {"error": error}:
                    raise RuntimeError(f"{action} did not return {error}")
            print(f"{len(actions)} peer operations returned {error}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("alpha_runtime", type=Path, help="Path to an alpha hol-guard-runtime")
    verify(parser.parse_args().alpha_runtime.resolve(strict=True))
