from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import hook_removal, hook_removal_sweep, native_runtime
from codex_plugin_scanner.guard.approval_gate import ApprovalGateError
from codex_plugin_scanner.guard.cli.commands_lifecycle_gate import lifecycle_gate_requirement
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.harness_disconnect_gate import disconnect_requires_fresh_authenticator
from codex_plugin_scanner.guard.hook_removal import remove_all_guard_hooks
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.guard.store import GuardStore

GUARD_COMMAND = "hol-guard hook --harness claude-code --event PreToolUse"
USER_COMMAND = "/usr/local/bin/my-audit-hook --log"


def _claude_settings() -> dict[str, object]:
    return {
        "model": "opus",
        "hooks": {
            "PreToolUse": [
                {"matcher": "*", "hooks": [{"type": "command", "command": GUARD_COMMAND}]},
                {"matcher": "Bash", "hooks": [{"type": "command", "command": USER_COMMAND}]},
            ],
            "Stop": [{"hooks": [{"type": "command", "command": GUARD_COMMAND}]}],
        },
    }


def _context(tmp_path: Path) -> HarnessContext:
    home = tmp_path / "home"
    home.mkdir()
    return HarnessContext(home_dir=home, workspace_dir=None, guard_home=tmp_path / "guard-home")


@pytest.mark.parametrize("reply_available", [True, False])
def test_remove_all_sweeps_unrecorded_hooks_with_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply_available: bool
) -> None:
    context = _context(tmp_path)
    claude = context.home_dir / ".claude"
    claude.mkdir()
    settings = claude / "settings.json"
    settings.write_text(json.dumps(_claude_settings()))
    original = settings.read_bytes()
    store = GuardStore(context.guard_home)

    planned = remove_all_guard_hooks(context=context, store=store, dry_run=True)
    assert planned["status"] == "planned"
    assert settings.read_bytes() == original

    if not reply_available:
        run_controller = hook_removal.run_removal_controller

        def lose_reply(
            request: hook_removal_sweep.ControllerRequest, *, target_count: int, on_dispatch: Callable[[], None]
        ) -> dict[str, object]:
            run_controller(request, target_count=target_count, on_dispatch=on_dispatch)
            raise TimeoutError("native removal reply lost")

        monkeypatch.setattr(hook_removal, "run_removal_controller", lose_reply)

    report = remove_all_guard_hooks(context=context, store=store)
    assert report["status"] == ("removed" if reply_available else "partial")
    assert report["removed_hook_count"] == (2 if reply_available else None)
    receipts = {path.suffix for path in (context.guard_home / "hook-removal-receipts").iterdir()}
    assert receipts == ({".attempt", ".retired"} if reply_available else {".attempt", ".complete", ".data"})
    if not reply_available:
        assert report["outcome_unconfirmed"] is True
        assert report["remaining"] is None
    assert report["reinstall_command"] == "hol-guard install --all"
    assert GUARD_COMMAND not in settings.read_text()
    assert USER_COMMAND in settings.read_text()
    backups = report["backups"]
    assert isinstance(backups, list) and len(backups) == 1
    assert Path(str(backups[0]["backup_path"])).read_bytes() == original
    assert report["backup_dir"] == str(Path(str(backups[0]["backup_path"])).parent)

    again = remove_all_guard_hooks(context=context, store=store)
    assert again["status"] == "nothing_to_remove"


def test_remove_all_reports_hooks_behind_a_symlinked_config(tmp_path: Path) -> None:
    context = _context(tmp_path)
    dotfiles = context.home_dir / "dotfiles"
    dotfiles.mkdir()
    target = dotfiles / "claude-settings.json"
    target.write_text(json.dumps(_claude_settings()))
    claude = context.home_dir / ".claude"
    claude.mkdir()
    link = claude / "settings.json"
    link.symlink_to(target)
    store = GuardStore(context.guard_home)

    planned = remove_all_guard_hooks(context=context, store=store, dry_run=True)
    assert planned["status"] == "planned"

    report = remove_all_guard_hooks(context=context, store=store)
    assert report["status"] == "partial"
    assert report["remaining"] == [{"harness": "claude-code", "path": str(link), "hook_count": 2}]
    harnesses = report["harnesses"]
    assert isinstance(harnesses, list)
    entry = next(item for item in harnesses if item["harness"] == "claude-code")
    assert entry["sweep_errors"] == ["settings.json:symlink_not_followed"]
    # The sweep never edits through the link, so the hooks stay and are reported.
    assert link.is_symlink()
    assert GUARD_COMMAND in target.read_text()


@pytest.mark.parametrize("controller_mode", ["missing", "oversized", "malformed"])
def test_missing_native_removal_authority_never_mutates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, controller_mode: str
) -> None:

    context = _context(tmp_path)
    settings = context.home_dir / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text(json.dumps(_claude_settings()))
    original = settings.read_bytes()
    store = GuardStore(context.guard_home)
    store.set_managed_install("claude-code", True, None, {}, "2026-11-18T00:00:00+00:00")
    revision = store.managed_install_revision()

    def prepare(*_args: object, start: dict[str, str], **_kwargs: object) -> dict[str, object]:
        return {
            "receipt_id": "a" * 32,
            "workflow": {
                **start,
                "targets": [{"harness": "claude-code", "reasons": ["managed_install"], "hook_count": 2}],
                "stamp": "20261217T000000Z",
            },
        }

    monkeypatch.setattr(hook_removal, "removal_preflight", prepare)
    monkeypatch.setattr(
        hook_removal, "removal_route", lambda: None if controller_mode == "missing" else hook_removal._WIRE["launch"][1]
    )
    facts = {"test": "x" * (1024 * 1024)} if controller_mode == "oversized" else {"test": object()}
    monkeypatch.setattr(hook_removal, "_native_target_facts", lambda *_a: facts)
    monkeypatch.setattr(hook_removal, "run_removal_controller", lambda *_a, **_k: pytest.fail("unexpected write"))
    monkeypatch.setattr(hook_removal, "recover_removal_controller", lambda *_a: pytest.fail("unexpected recovery"))
    report = remove_all_guard_hooks(context=context, store=store)
    assert report["status"] == "partial"
    assert report["backups"] == []
    assert report["removed_hook_count"] == 0
    assert (
        report["reason"]
        == {
            "missing": "native_hook_removal_controller_unavailable",
            "oversized": "native_hook_removal_request_too_large",
            "malformed": "native_hook_removal_preparation_failed",
        }[controller_mode]
    )
    assert settings.read_bytes() == original
    assert store.managed_install_revision() == revision


def test_remove_all_skips_harness_when_backup_fails(tmp_path: Path) -> None:
    context = _context(tmp_path)
    claude = context.home_dir / ".claude"
    claude.mkdir()
    settings = claude / "settings.json"
    settings.write_text(json.dumps(_claude_settings()))
    original = settings.read_bytes()

    store = GuardStore(context.guard_home)
    # A file where the backups folder belongs: no copy can be written.
    backup_root = context.guard_home / "backups"
    backup_root.write_bytes(b"occupied")
    report = remove_all_guard_hooks(context=context, store=store)

    assert report["status"] == "partial"
    assert settings.read_bytes() == original
    assert backup_root.read_bytes() == b"occupied"
    harnesses = report["harnesses"]
    assert isinstance(harnesses, list)
    claude_entry = next(item for item in harnesses if item["harness"] == "claude-code")
    assert claude_entry["adapter_uninstall"] == "skipped"
    assert str(claude_entry["backup_error"]).startswith("backup_failed: ")
    assert report["backup_dir"] is None


def test_remove_all_without_a_native_plan_edits_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import hook_removal_sweep

    context = _context(tmp_path)
    claude = context.home_dir / ".claude"
    claude.mkdir()
    settings = claude / "settings.json"
    settings.write_text(json.dumps(_claude_settings()))
    original = settings.read_bytes()

    def no_plan(_feature: object, _command: object, request: dict[str, object], **_kwargs: object) -> None:
        assert request["op"] in ("preflight", "plan"), "an unavailable plan must stop before backup or sweep"
        return None

    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", no_plan)
    store = GuardStore(context.guard_home)

    planned = remove_all_guard_hooks(context=context, store=store, dry_run=True)
    assert planned["status"] == "planned"
    planned_harnesses = planned["harnesses"]
    assert isinstance(planned_harnesses, list)
    assert all("hook_scan_unavailable" in item["reasons"] for item in planned_harnesses)

    report = remove_all_guard_hooks(context=context, store=store)
    assert report["status"] == "partial"
    assert report["removed_hook_count"] == 0
    assert settings.read_bytes() == original
    harnesses = report["harnesses"]
    assert isinstance(harnesses, list)
    assert {item["adapter_uninstall"] for item in harnesses} == {"skipped"}


@pytest.mark.parametrize("oversized", [False, True])
@pytest.mark.parametrize(
    ("returncode", "expected"),
    [
        (0, None),
        (3, "approval_gate_interactive_required"),
        (4, "approval_gate_confirmation_declined"),
        (5, "approval_gate_confirmation_declined"),
        (-2, "approval_gate_confirmation_declined"),
        (2, "approval_gate_confirmation_declined"),
    ],
)
@pytest.mark.parametrize("earlier_selected_runtime", [False, True])
def test_native_presence_uses_the_bundled_launcher_and_inherits_the_terminal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    returncode: int,
    expected: str | None,
    oversized: bool,
    earlier_selected_runtime: bool,
) -> None:
    executable = tmp_path / "hol-guard-runtime"
    plan: dict[str, object] = {"home": str(tmp_path), "workspace": None, "harnesses": ["codex"], "active": []}
    features = ["native-hook-removal-presence-plan-v1", "native-hook-removal-presence-scope-v1"]
    if oversized:
        plan["workspace"] = str(tmp_path / ("é" * 1500))
    runtime = SimpleNamespace(
        available=True,
        compatible=True,
        manifest=object(),
        identity=SimpleNamespace(path=executable),
        capabilities=SimpleNamespace(features=features),
    )
    selected = (
        SimpleNamespace(**{**vars(runtime), "manifest": None, "identity": SimpleNamespace(path=tmp_path / "earlier")})
        if earlier_selected_runtime
        else runtime
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_kwargs: selected)

    def bundled(*, deadline_monotonic: float):
        assert earlier_selected_runtime and deadline_monotonic > time.monotonic()
        return runtime

    monkeypatch.setattr(native_runtime, "native_bundled_helper_status", bundled)

    def read_scope(path: Path, args: tuple[str, ...], **kwargs: object) -> str:
        assert oversized
        assert path == executable and args == ("hook-removal-presence", "--scope-stdin")
        payload = kwargs["input_text"]
        assert isinstance(payload, str) and json.loads(payload) == plan
        assert kwargs["timeout_seconds"] == 65
        return "codex"

    if oversized:
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr(native_runtime, "_run_native_process", read_scope)

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        assert argv[:2] == [str(executable), "hook-removal-presence"]
        if oversized:
            assert argv[2:] == ["codex"]
        else:
            assert argv[2] == "--plan" and json.loads(argv[3]) == plan
        assert kwargs.keys() == {"cwd", "env", "check"}
        assert kwargs["cwd"] == executable.parent
        return subprocess.CompletedProcess(argv, returncode)

    def unexpected_input(_prompt: str) -> str:
        pytest.fail("the parent tried to read after selecting the native prompt")

    monkeypatch.setattr(
        runtime_request, "subprocess", SimpleNamespace(run=run, SubprocessError=subprocess.SubprocessError)
    )
    monkeypatch.setattr("builtins.input", unexpected_input)
    if expected is None:
        hook_removal._confirm_plan(plan=plan)
    else:
        with pytest.raises(ApprovalGateError) as failure:
            hook_removal._confirm_plan(plan=plan)
        assert failure.value.code == expected


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("available", False),
        ("compatible", False),
        ("manifest", None),
        ("identity", None),
        ("capabilities", None),
        ("capabilities", SimpleNamespace(features=("native-hook-removal-presence-v1",))),
    ],
)
def test_unqualified_runtime_cannot_confirm_in_python(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str, value: object
) -> None:
    runtime = SimpleNamespace(
        available=True,
        compatible=True,
        manifest=object(),
        identity=SimpleNamespace(path=tmp_path / "hol-guard-runtime"),
        capabilities=SimpleNamespace(features=("native-hook-removal-presence-plan-v1",)),
    )
    setattr(runtime, field, value)
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_kwargs: runtime)
    monkeypatch.setattr(native_runtime, "native_bundled_helper_status", lambda **_kwargs: runtime)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)

    def unexpected_child(*_args: object, **_kwargs: object) -> None:
        pytest.fail("an unqualified runtime cannot confirm hook removal")

    monkeypatch.setattr(
        runtime_request,
        "subprocess",
        SimpleNamespace(run=unexpected_child, SubprocessError=subprocess.SubprocessError),
    )
    monkeypatch.setattr("builtins.input", unexpected_child)

    with pytest.raises(ApprovalGateError) as failure:
        hook_removal._confirm_plan(
            plan={"home": str(tmp_path), "workspace": None, "harnesses": ["codex"], "active": []}
        )
    assert failure.value.code == "approval_gate_confirmation_declined"


@pytest.mark.parametrize("scope", [None, "", " ", "--scope-stdin"])
def test_native_presence_refuses_missing_or_ambiguous_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scope: str | None
) -> None:
    runtime = SimpleNamespace(
        available=True,
        compatible=True,
        manifest=object(),
        identity=SimpleNamespace(path=tmp_path / "hol-guard-runtime"),
        capabilities=SimpleNamespace(features=hook_removal._OFFLINE["presence"]["features"][1]),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_kwargs: runtime)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    read = Mock(return_value=scope)
    monkeypatch.setattr(native_runtime, "_run_native_process", read)
    prompt = Mock(side_effect=AssertionError("invalid scope reached the terminal"))
    monkeypatch.setattr(
        runtime_request, "subprocess", SimpleNamespace(run=prompt, SubprocessError=subprocess.SubprocessError)
    )
    with pytest.raises(ApprovalGateError) as failure:
        hook_removal._confirm_plan({"workspace": "a" * 9000})
    assert failure.value.code == "approval_gate_confirmation_declined"
    read.assert_called_once()
    prompt.assert_not_called()


def test_lifecycle_gate_requires_step_up_for_hooks_remove_but_not_dry_run() -> None:
    import argparse

    live = argparse.Namespace(guard_command="hooks", hooks_command="remove", dry_run=False)
    requirement = lifecycle_gate_requirement(live)
    assert requirement is not None and requirement.action == "hooks.remove"
    # A recently verified authenticator code must not carry over to removing protection.
    assert disconnect_requires_fresh_authenticator(requirement.action)
    dry = argparse.Namespace(guard_command="hooks", hooks_command="remove", dry_run=True)
    assert lifecycle_gate_requirement(dry) is None
    repair = argparse.Namespace(guard_command="repair", dry_run=False)
    assert lifecycle_gate_requirement(repair) is not None
    assert lifecycle_gate_requirement(argparse.Namespace(guard_command="repair", dry_run=True)) is None


def _write_settings(tmp_path: Path) -> tuple[Path, Path, Path]:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    settings = home / ".claude" / "settings.json"
    settings.write_text(json.dumps(_claude_settings()))
    return home, tmp_path / "guard-home", settings


def _remove_args(home: Path, guard_home: Path, *extra: str) -> list[str]:
    return ["guard", "hooks", "remove", "--all", "--home", str(home), "--guard-home", str(guard_home), *extra]


def test_cli_hooks_remove_refuses_without_tty_when_no_gate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home, guard_home, settings = _write_settings(tmp_path)
    original = settings.read_bytes()
    assert main(_remove_args(home, guard_home, "--json")) == 4
    assert settings.read_bytes() == original
    assert "approval_gate_interactive_required" in capsys.readouterr().out


def test_cli_hooks_remove_dry_run_changes_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home, guard_home, settings = _write_settings(tmp_path)
    original = settings.read_bytes()
    assert main(_remove_args(home, guard_home, "--dry-run", "--json")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "planned" and payload["dry_run"] is True
    assert settings.read_bytes() == original


@pytest.mark.parametrize("native_outcome", [None, 0])
def test_cli_hooks_remove_preserves_user_hooks_after_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], native_outcome: int | None
) -> None:
    home, guard_home, settings = _write_settings(tmp_path)
    scan = Mock(wraps=hook_removal._plan_hook_removal)
    monkeypatch.setattr(hook_removal, "_plan_hook_removal", scan)
    monkeypatch.setattr(runtime_request, "terminal_plan_status", lambda _plan, _contract: native_outcome)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    if native_outcome is None:
        original = settings.read_bytes()
        assert main(_remove_args(home, guard_home, "--json")) == 4
        assert settings.read_bytes() == original
        assert "approval_gate_confirmation_declined" in capsys.readouterr().out
        scan.assert_not_called()
        return
    assert main(_remove_args(home, guard_home, "--json")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "removed"
    scan.assert_not_called()
    assert GUARD_COMMAND not in settings.read_text(encoding="utf-8")
    assert USER_COMMAND in settings.read_text(encoding="utf-8")
