"""Exercise the installed planner and receipt verifier across the transport boundary."""

from pathlib import Path

from codex_plugin_scanner.guard.native_restricted_pytest import contained_plan_matches
from codex_plugin_scanner.guard.runtime.contained_test_request import authorization_plan


def test_live_runner_requires_the_original_command_and_every_directory(tmp_path: Path) -> None:
    caller = tmp_path / "caller"
    project = caller / "nested project"
    project.mkdir(parents=True)
    argv = ("node", "vitest.mjs", "run", "a file's name.ts")
    context = {"kind": "vitest", "workspace": str(tmp_path), "cwd": str(caller), "plan": str(project)}
    command, directories, mode = authorization_plan("runner", argv, **context)
    assert directories == [str(tmp_path), str(caller), str(project)]
    request = {"operation": "runner", "command": argv, **context}
    reply = {"command": command, "directories": directories, "receipt": mode}
    assert contained_plan_matches(request, reply)
    for change in (
        {"command": "node vitest.mjs run"},
        {"directories": directories[:-1]},
        {"directories": directories[1:]},
        {"directories": [directories[0], directories[2], directories[1]]},
        {"directories": [directories[0], directories[1], directories[1]]},
        {"receipt": "carry"},
    ):
        assert not contained_plan_matches(request, {**reply, **change})
    assert not contained_plan_matches({**request, "command": argv[:-1]}, reply)
    assert contained_plan_matches(request, reply)
