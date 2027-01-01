"""A hook's sandbox launch starts without the Guard command surface."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard.cli import contained_launch

_SURFACE = (
    "codex_plugin_scanner.guard.cli.commands",
    "codex_plugin_scanner.guard.cli.commands_parser",
    "codex_plugin_scanner.guard.cli.commands_support",
    "codex_plugin_scanner.guard.cli._commands_shared",
    "codex_plugin_scanner.guard.cli.commands_support_runtime_resolution",
)


def _launch(tmp_path: Path, harness: str = "claude-code") -> list[str]:
    return [
        "guard",
        "execute-contained-test",
        *("--harness", harness),
        *("--guard-home", str(tmp_path / "guard")),
        *("--workspace", str(tmp_path / "project")),
        *("--request-file", str(tmp_path / "request.json")),
        *("--request-sha256", "0" * 64),
        *("--home", str(tmp_path / "home")),
    ]


def test_only_the_launch_a_hook_writes_takes_the_fast_path(tmp_path: Path) -> None:
    launch = _launch(tmp_path)
    accepts = contained_launch.is_contained_launch_fast_path_argv
    assert accepts(launch)
    assert accepts(launch[1:])
    assert accepts([*launch, "--timeout-seconds", "60"])
    assert not accepts([*launch, "--help"])
    assert not accepts([*launch, "--json", "1"])
    assert not accepts([*launch, "--harness", "codex"])
    assert not accepts([*launch[:-1], "--json"])
    assert not accepts([*launch[:-1], ""])
    for start in range(2, len(launch), 2):
        assert not accepts(launch[:start] + launch[start + 2 :]), launch[start]
    assert not accepts(["guard", "execute-bound-bash", *launch[2:]])
    assert not accepts([])


@pytest.mark.parametrize("module_route", [False, True])
def test_a_sandbox_launch_skips_the_command_surface(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, module_route: bool
) -> None:
    from codex_plugin_scanner.guard import native_context, store
    from codex_plugin_scanner.guard.cli import commands_dispatch_contained, desktop_daemon_workers

    steps: list[str] = []
    seen: dict[str, object] = {}

    class FakeStore:
        def __init__(self, guard_home: Path, **options: object) -> None:
            # The first native call waits for the status resolved beside the imports.
            assert "status" in steps
            steps.append("store")
            seen.update(store_home=guard_home, options=options)

    def handler(args: object, **given: object) -> int:
        steps.append("handler")
        seen.update(args=args, given=given)
        return 7

    monkeypatch.setattr(desktop_daemon_workers, "_resolve_runtime_status", lambda: steps.append("status"))
    monkeypatch.setattr(desktop_daemon_workers, "_runtime_status", None)
    monkeypatch.setattr(native_context, "bind_context_digest_home", lambda home: seen.update(bound=home))
    monkeypatch.setattr(store, "GuardStore", FakeStore)
    monkeypatch.setattr(commands_dispatch_contained, "_run_guard_execute_contained_test_command", handler)
    for name in _SURFACE:
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.delitem(sys.modules, "codex_plugin_scanner.cli", raising=False)
    monkeypatch.delattr(codex_plugin_scanner, "cli", raising=False)
    launch = _launch(tmp_path)
    monkeypatch.setattr(sys, "argv", ["cli.py" if module_route else "hol-guard", *launch])

    from codex_plugin_scanner.cli import main

    assert main(launch) == 7
    assert steps == ["status", "store", "handler"]
    guard_home = (tmp_path / "guard").resolve()
    assert seen["bound"] == seen["store_home"] == guard_home
    assert seen["options"] == {"source": "default", "prime_policy_integrity": False, "allow_system_keyring": False}
    given = seen["given"]
    assert isinstance(given, dict)
    assert given["guard_home"] == guard_home
    assert given["workspace"] == (tmp_path / "project").resolve()
    context = given["context"]
    assert context.home_dir == (tmp_path / "home").resolve()
    assert context.workspace_dir == given["workspace"]
    assert context.home_override_explicit and context.workspace_override_explicit
    assert not [name for name in _SURFACE if name in sys.modules]


def test_the_sandbox_handlers_own_imports_leave_the_command_surface_out() -> None:
    import subprocess

    probe = (
        "import sys\n"
        "from codex_plugin_scanner.guard.cli import commands_dispatch_contained, commands_hook_native_authority\n"
        f"print([name for name in {_SURFACE!r} if name in sys.modules])\n"
    )
    answer = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=True, timeout=120)
    assert answer.stdout.strip() == "[]"


def test_the_fast_path_reads_a_launch_as_the_full_parser_does(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard import store
    from codex_plugin_scanner.guard.cli import commands_dispatch_contained, desktop_daemon_workers
    from codex_plugin_scanner.guard.cli.commands_lifecycle_gate import lifecycle_gate_requirement

    launch = [*_launch(tmp_path, "codex"), "--timeout-seconds", "60"]
    full = _build_parser("plugin-scanner", program_mode="combined").parse_args(launch)
    # The approval gate the fast path does not ask never applied to this command.
    assert lifecycle_gate_requirement(full) is None
    seen: list[dict[str, object]] = []

    def handler(args: object, **_given: object) -> int:
        seen.append(vars(args))
        return 0

    monkeypatch.setattr(desktop_daemon_workers, "_resolve_runtime_status", lambda: None)
    monkeypatch.setattr(desktop_daemon_workers, "_runtime_status", None)
    monkeypatch.setattr(store, "GuardStore", lambda *_args, **_options: object())
    monkeypatch.setattr(commands_dispatch_contained, "_run_guard_execute_contained_test_command", handler)
    assert contained_launch.run_contained_launch_cli(launch) == 0
    assert seen and seen[0].items() <= vars(full).items()


def test_a_store_that_cannot_open_ends_the_launch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from codex_plugin_scanner.guard import store
    from codex_plugin_scanner.guard.cli import commands_dispatch_contained, desktop_daemon_workers

    def refuse(*_args: object, **_options: object) -> object:
        raise TimeoutError("synthetic store wait")

    def never(*_args: object, **_given: object) -> int:
        raise AssertionError("the sandbox ran without a store")

    monkeypatch.setattr(desktop_daemon_workers, "_resolve_runtime_status", lambda: None)
    monkeypatch.setattr(desktop_daemon_workers, "_runtime_status", None)
    monkeypatch.setattr(store, "GuardStore", refuse)
    monkeypatch.setattr(commands_dispatch_contained, "_run_guard_execute_contained_test_command", never)
    assert contained_launch.run_contained_launch_cli(_launch(tmp_path)) == 2
    assert "synthetic store wait" in capsys.readouterr().err
