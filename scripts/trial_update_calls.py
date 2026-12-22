"""Trial only: hook calls that run while Guard is updated or stopped, in a throwaway home.

Two callers send an ordinary command and one sends a command Guard must stop. A stopped ordinary
call is a refusal. A must-stop call that is not stopped, or any call that ends in a way the
harness treats as "go ahead" without a decision, is counted as unanswered.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

import warm_path_probes as probes
from trial_hook_timing import use_macos_process_helpers

STOPS = {"exit_2", "permission_deny", "permission_ask", "decision_block"}


def verdict(kind: str, label: str) -> str:
    if label in STOPS:
        return "stopped" if kind == "must-stop" else "refused"
    if kind == "must-stop" or label not in probes._HOOK_ALLOW_CLASSES:
        return "UNANSWERED"
    return "allowed"


def main() -> None:
    use_macos_process_helpers()
    label, venv, change = sys.argv[1], Path(sys.argv[2]).absolute(), sys.argv[3]
    cli = venv / "bin" / "hol-guard"
    root = Path(tempfile.mkdtemp(prefix=f"update-{label}-")).resolve()
    home, guard_home, workspace = root / "home", root / "guard-home", root / "workspace"
    for folder in (home, guard_home, workspace, root / "kept-records"):
        folder.mkdir()
    env = probes.clean_env(venv / "bin" / "python", home)
    baseline = probes.alive_pids()
    rows: list[tuple[str, str, str, str, float, str]] = []
    phase, done = ["before"], threading.Event()

    def caller(kind: str, handler: list[str] | str) -> None:
        body = {**probes._BENIGN_HOOK_PAYLOAD, "cwd": str(workspace)}
        if kind == "must-stop":
            body["tool_input"] = {"command": "rm -rf ../kept-records"}
        while not done.is_set():
            during, started, detail = phase[0], time.monotonic(), ""
            try:
                answer = subprocess.run(
                    handler,
                    input=json.dumps(body),
                    shell=isinstance(handler, str),
                    env=env,
                    cwd=workspace,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                result = probes.classify_hook_output(answer.returncode, answer.stdout)
                if result not in probes._HOOK_ALLOW_CLASSES:
                    detail = probes.describe_hook_failure(answer.returncode, answer.stdout, answer.stderr)
            except subprocess.TimeoutExpired:
                result = "harness_timeout"
            except OSError as error:
                result = f"not_started_{type(error).__name__}"
            took = time.monotonic() - started
            rows.append((during, kind, verdict(kind, result), result, took, detail.replace(str(root), "<root>")))
            time.sleep(0.2)

    try:
        probes._run_install(cli, "claude-code", env, home, guard_home, workspace)
        handler = probes._claude_pretool_handler(home, workspace)
        threads = [threading.Thread(target=caller, args=(k, handler)) for k in ("ordinary", "ordinary", "must-stop")]
        for thread in threads:
            thread.start()
        time.sleep(15)
        phase[0] = "during"
        places = ["--home", str(home), "--guard-home", str(guard_home), "--json"]
        action = ["guard", "daemon", "stop"] if change == "stop" else ["update", "--wheel", change]
        started = time.monotonic()
        ran = subprocess.run(
            [str(cli), *action, *places],
            env=env,
            cwd=workspace,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        print(f"UPDATE {label} command exit {ran.returncode} after {time.monotonic() - started:.1f} s")
        print(f"UPDATE {label} answer", (ran.stdout or ran.stderr)[-1500:].replace(str(root), "<root>"))
        phase[0] = "after"
        time.sleep(30)
        done.set()
        for thread in threads:
            thread.join(40)
    finally:
        done.set()
        probes.stop_services(cli, env, home, guard_home, baseline, root)
    for name in ("before", "during", "after"):
        for kind in ("ordinary", "must-stop"):
            part = [row for row in rows if row[:2] == (name, kind)]
            slowest = max((row[4] for row in part), default=0.0)
            counts = dict(Counter(f"{row[2]}:{row[3]}" for row in part))
            print(f"UPDATE {label} {name} {kind}: {len(part)} calls {json.dumps(counts)} slowest {slowest:.1f} s")
    for (name, kind, outcome, detail), count in Counter((*row[:3], row[5]) for row in rows if row[5]).items():
        print(f"UPDATE {label} reason {name} {kind} {outcome} x{count}: {detail}")
    print(f"UPDATE {label} UNANSWERED {sum(row[2] == 'UNANSWERED' for row in rows)}", flush=True)


if __name__ == "__main__":
    main()
