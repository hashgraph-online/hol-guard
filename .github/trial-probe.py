"""Run two scratch-script cases' exact commands through the hook bridge and the sink, with a real daemon."""

import hashlib, json, os, secrets, subprocess, sys, tempfile
from urllib.parse import urlencode

runtime, cli = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
os.umask(0o022)
base = os.path.realpath(tempfile.mkdtemp(prefix="wp5-home-", dir="/tmp"))
home, guard = os.path.join(base, "home"), os.path.join(base, "guard")
ws = os.path.join(home, "project")
for folder in (home, guard, ws):
    os.mkdir(folder)
os.chmod(guard, 0o700)
subprocess.run(["git", "init", "-q", ws], check=True)
env = {"PATH": "/usr/bin:/bin", "HOME": home}
prefix = "/tmp/wp5-scratch-" + secrets.token_hex(6)


def put(path, text, mode=0o644):
    with open(path, "w") as handle:
        handle.write(text)
    os.chmod(path, mode)


put(os.path.join(ws, "a.txt"), "x\n")
rows = "cat > %s-rows.json <<'EOF'\n{\"rows\": [1, 2, 3]}\nEOF" % prefix
count = "cat > %s-count.py <<'EOF'\nimport json, sys\nsource = open(sys.argv[1]) if len(sys.argv) > 1 else sys.stdin\nprint(len(json.load(source)[\"rows\"]))\nEOF" % prefix
listing = "cat > %s-listing.sh <<'EOF'\n#!/bin/sh\nset -eu\nls\ngit status --short\necho listing done\nEOF" % prefix
commands = [
    rows, count,
    f"python3 {prefix}-count.py {prefix}-rows.json",
    f"python3 {prefix}-count.py < {prefix}-rows.json 2>&1 | tail -5",
    listing,
    f"bash {prefix}-listing.sh",
    f"sh -eu {prefix}-listing.sh 2>&1 | tail -20",
]
inst = subprocess.run([os.path.join(os.path.dirname(cli), "python"), "-I", "-c", """
import sys
from datetime import datetime, timezone
from pathlib import Path
from codex_plugin_scanner.guard.cli.install_commands import apply_managed_install
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.store import GuardStore
home, guard, ws = map(Path, sys.argv[1:4])
context = HarnessContext(home_dir=home, workspace_dir=ws, guard_home=guard, home_override_explicit=True, workspace_override_explicit=True)
payload = apply_managed_install("install", "omp", False, context, GuardStore(guard), str(ws), datetime.now(timezone.utc).isoformat())
print("installed", (payload.get("managed_install") or {}).get("active"))
""", home, guard, ws], capture_output=True, text=True, timeout=120, env=env)
print(inst.stdout.strip()[-200:], inst.stderr.strip()[-600:])
up = subprocess.run([cli, "daemon", "ensure", "--home", home, "--guard-home", guard, "--workspace", ws],
                    capture_output=True, text=True, timeout=150, env=env)
print("daemon ensure exit", up.returncode)
config = json.dumps({"harness": "omp", "guard_home": guard, "timeout_ms": 30000,
                     "query": urlencode({"guard-home": guard, "workspace": ws, "home": home})})


def sink(command):
    folder = tempfile.mkdtemp(prefix="hol-guard-contained-test-", dir="/tmp")
    raw = json.dumps({"schema": "guard-contained-test-request.v1", "workspace": ws, "payload": {
        "hook_event_name": "PreToolUse", "tool_name": "bash", "tool_call_id": "call_wheel",
        "tool_input": {"command": command}}}).encode()
    request = os.path.join(folder, "request.json")
    with open(request, "wb") as handle:
        handle.write(raw)
    os.chmod(request, 0o600)
    done = subprocess.run(
        [runtime, "contained-workspace-sink", "--harness", "omp", "--guard-home", guard, "--workspace", ws,
         "--request-file", request, "--request-sha256", hashlib.sha256(raw).hexdigest(), "--home", home],
        cwd=ws, capture_output=True, text=True, timeout=120, env=env)
    print("    sink exit", done.returncode, "| out:", done.stdout.strip().replace("\n", " / ")[:200],
          "| err:", done.stderr.strip().replace("\n", " / ")[:300])


try:
    for entry in (False, True):
        marker = os.path.join(guard, "contained-entry-v1.json")
        if entry:
            put(marker, json.dumps({"schema": "guard.contained-entry.v1", "harnesses": ["omp"]}), 0o600)
        for index, command in enumerate(commands):
            data = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "bash", "tool_call_id": "call_b",
                               "tool_input": {"command": command}})
            done = subprocess.run([runtime, "pi-hook-bridge", config], input=data + "\n", cwd=ws,
                                  capture_output=True, text=True, timeout=60, env=env)
            try:
                answer = json.loads(done.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError):
                print("entry", entry, "cmd", index, "bridge rc", done.returncode, done.stdout[:300], done.stderr[:300])
                continue
            body = answer.get("response", answer)
            if isinstance(body.get("body"), str):
                body = json.loads(body["body"])
            keys = ("decision", "policy_action", "reason_code", "required_execution_profile", "native_contained_sink", "reason")
            print("entry", entry, "cmd", index, {k: str(body[k])[:160] for k in keys if k in body} or str(answer)[:400])
            if body.get("policy_action") == "sandbox-required":
                sink(command)
            elif body.get("decision") != "deny":
                ran = subprocess.run(["/bin/bash", "-c", command], cwd=ws, capture_output=True, text=True, timeout=30, env=env)
                print("    host exit", ran.returncode, ran.stdout.strip().replace("\n", " / ")[:160], ran.stderr.strip()[:160])
finally:
    subprocess.run([cli, "daemon", "stop", "--home", home, "--guard-home", guard], capture_output=True, timeout=60, env=env)
    for suffix in ("-rows.json", "-count.py", "-listing.sh"):
        if os.path.exists(prefix + suffix):
            os.unlink(prefix + suffix)
print("base", base)
