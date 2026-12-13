from __future__ import annotations

import json
import subprocess
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import (
    hook_removal,
    hook_removal_preflight,
    hook_removal_presence,
    hook_removal_sweep,
    native_runtime,
)
from codex_plugin_scanner.guard.approval_gate import ApprovalGateError
from codex_plugin_scanner.guard.cli.commands_lifecycle_gate import lifecycle_gate_requirement
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.harness_disconnect_gate import disconnect_requires_fresh_authenticator
from codex_plugin_scanner.guard.hook_removal import remove_all_guard_hooks
from codex_plugin_scanner.guard.hook_removal_presence import CONFIRMATION_PHRASE, require_typed_presence
from codex_plugin_scanner.guard.hook_removal_sweep import finalize_backups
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


@pytest.mark.parametrize("scoped", [False, True])
def test_remove_hook_wire_keeps_both_runtime_contracts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scoped: bool
) -> None:
    context = _context(tmp_path)
    config = str(context.home_dir / ".claude" / "settings.json")
    backup = str(context.guard_home / "backups" / "settings.json")
    entry = {"harness": "claude-code", "original_path": config, "backup_path": backup, "sha256": "a" * 64}
    expected = {"swept_hook_count": 2, "sweep_errors": []}
    operations: list[str] = []

    def runtime(_feature: str, _command: str, request: Mapping[str, object], **_kwargs: object) -> dict[str, object]:
        op = str(request["op"])
        operations.append(op)
        if op == "files":
            return {"files": [config]}
        if op in {"backup", "prepare-backup"}:
            return {"outcome": "ok", "entries": [entry]}
        if op == "sweep-summary":
            return expected
        assert op == "sweep"
        return {"files": [{"path": config, "removed": 2, "wrote": True, "error": None, "event_names": []}]}

    monkeypatch.setattr(hook_removal_sweep, "runtime_offers", lambda _feature: scoped)
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", runtime)
    assert hook_removal_sweep.backup_harness_files(Path(backup).parent, "claude-code", context, skip=()) == [entry]
    assert hook_removal_sweep.sweep_harness("claude-code", context, dry_run=False) == expected
    assert operations == (["prepare-backup", "sweep-summary"] if scoped else ["files", "backup", "sweep"])


@pytest.mark.parametrize("report_available", [True, False])
def test_remove_all_sweeps_unrecorded_hooks_with_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report_available: bool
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

    if not report_available:
        native_answer = hook_removal_sweep.runtime_answer

        def without_report(
            feature: str,
            command: str,
            request: Mapping[str, object],
            *,
            output_limit: int,
            timeout_seconds: float | None = None,
            deadline: float | None = None,
        ) -> dict[str, object] | None:
            if request["op"] in ("report", "finish-report"):
                return None
            return native_answer(
                feature, command, request, output_limit=output_limit, timeout_seconds=timeout_seconds, deadline=deadline
            )

        monkeypatch.setattr(hook_removal_sweep, "runtime_answer", without_report)

    report = remove_all_guard_hooks(context=context, store=store)
    assert report["status"] == ("removed" if report_available else "partial")
    assert report["removed_hook_count"] == (2 if report_available else 0)
    if not report_available:
        assert report["remaining"] == [{"harness": "claude-code", "path": "", "hook_count": 2}]
    assert report["reinstall_command"] == "hol-guard install --all"
    assert GUARD_COMMAND not in settings.read_text()
    assert USER_COMMAND in settings.read_text()
    backups = report["backups"]
    assert isinstance(backups, list) and len(backups) == 1
    assert Path(str(backups[0]["backup_path"])).read_bytes() == original

    again = remove_all_guard_hooks(context=context, store=store)
    assert again["status"] == "nothing_to_remove"


def test_native_report_refuses_to_verify_an_oversized_config(tmp_path: Path) -> None:
    context = _context(tmp_path)
    settings = context.home_dir / ".claude" / "settings.json"
    settings.parent.mkdir()
    with settings.open("wb") as handle:
        handle.truncate(8 * 1024 * 1024 + 1)

    with pytest.raises(hook_removal_sweep.SweepUnavailableError):
        hook_removal_sweep.removal_report(
            context, [{"harness": "claude-code", "hook_count": 0, "adapter_uninstall": "ok"}]
        )


@pytest.mark.parametrize("target_is_directory", [False, True])
def test_native_report_ignores_links_without_a_config_file(tmp_path: Path, target_is_directory: bool) -> None:
    context = _context(tmp_path)
    settings = context.home_dir / ".claude" / "settings.json"
    settings.parent.mkdir()
    target = context.home_dir / "settings-target"
    if target_is_directory:
        target.mkdir()
    settings.symlink_to(target, target_is_directory=target_is_directory)

    report = hook_removal_sweep.removal_report(
        context, [{"harness": "claude-code", "hook_count": 0, "adapter_uninstall": "ok"}]
    )
    assert report["status"] == "removed"
    assert report["remaining"] == []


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
    entry = next(item for item in report["harnesses"] if item["harness"] == "claude-code")
    assert entry["sweep_errors"] == ["settings.json:symlink_not_followed"]
    # The sweep never edits through the link, so the hooks stay and are reported.
    assert link.is_symlink()
    assert GUARD_COMMAND in target.read_text()


def test_remove_all_backs_up_before_editing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import hook_removal

    context = _context(tmp_path)
    claude = context.home_dir / ".claude"
    claude.mkdir()
    settings = claude / "settings.json"
    settings.write_text(json.dumps(_claude_settings()))
    original = settings.read_bytes()
    real_sweep = hook_removal.sweep_harness
    seen_backups: list[bytes] = []

    def sweep_after_backup_check(harness: str, ctx: HarnessContext, *, dry_run: bool):
        if not dry_run and harness == "claude-code":
            backup_root = context.guard_home / "backups"
            seen_backups.extend(path.read_bytes() for path in backup_root.rglob("claude-code-*"))
        return real_sweep(harness, ctx, dry_run=dry_run)

    monkeypatch.setattr(hook_removal, "sweep_harness", sweep_after_backup_check)
    monkeypatch.setattr(hook_removal, "_supports_native_targets", lambda: False)
    from codex_plugin_scanner.guard import hook_removal_workflow

    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: False)
    report = remove_all_guard_hooks(context=context, store=GuardStore(context.guard_home))

    assert report["status"] == "removed"
    assert seen_backups == [original]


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

    def no_plan(_feature: object, _command: object, request: dict, **_kwargs: object) -> None:
        assert request["op"] == "plan", "an unavailable plan must stop before backup or sweep"
        return None

    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", no_plan)
    monkeypatch.setattr(hook_removal_preflight, "supports_removal_preflight", lambda: False)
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


def test_typed_presence_refuses_non_interactive_and_wrong_phrase() -> None:
    with pytest.raises(ApprovalGateError) as non_tty:
        require_typed_presence(affected="codex", isatty=lambda: False)
    assert non_tty.value.code == "approval_gate_interactive_required"
    with pytest.raises(ApprovalGateError):
        require_typed_presence(affected="codex", isatty=lambda: True, read_line=lambda _p: "yes")

    def eof(_prompt: str) -> str:
        raise EOFError

    with pytest.raises(ApprovalGateError):
        require_typed_presence(affected="codex", isatty=lambda: True, read_line=eof)
    require_typed_presence(
        affected="codex",
        isatty=lambda: True,
        read_line=lambda _p: f"  {CONFIRMATION_PHRASE.upper()} ",
    )


@pytest.mark.parametrize("planned", [False, True])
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
def test_native_presence_uses_the_bundled_launcher_and_inherits_the_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returncode: int, expected: str | None, planned: bool
) -> None:
    executable = tmp_path / "hol-guard-runtime"
    plan: dict[str, object] = {"home": str(tmp_path), "workspace": None, "harnesses": ["codex"], "active": []}
    features = ["native-hook-removal-presence-v1"]
    if planned:
        features.append("native-hook-removal-presence-plan-v1")
    runtime = SimpleNamespace(
        available=True,
        compatible=True,
        manifest=object(),
        identity=SimpleNamespace(path=executable),
        capabilities=SimpleNamespace(features=features),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda: runtime)

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        assert argv[:2] == [str(executable), "hook-removal-presence"]
        if planned:
            assert argv[2] == "--plan" and json.loads(argv[3]) == plan
        else:
            assert argv[2:] == ["codex"]
        assert kwargs.keys() == {"cwd", "env", "check"}
        assert kwargs["cwd"] == executable.parent
        return subprocess.CompletedProcess(argv, returncode)

    def unexpected_input(_prompt: str) -> str:
        pytest.fail("the parent tried to read after selecting the native prompt")

    def affected() -> str:
        if planned:
            pytest.fail("the parent scanned before the native prompt")
        return "codex"

    monkeypatch.setattr(
        hook_removal_presence, "subprocess", SimpleNamespace(run=run, SubprocessError=subprocess.SubprocessError)
    )
    monkeypatch.setattr("builtins.input", unexpected_input)
    if expected is None:
        require_typed_presence(affected=affected, plan=plan)
    else:
        with pytest.raises(ApprovalGateError) as failure:
            require_typed_presence(affected=affected, plan=plan)
        assert failure.value.code == expected


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("available", False),
        ("compatible", False),
        ("manifest", None),
        ("identity", None),
        ("capabilities", None),
        ("capabilities", SimpleNamespace(features=())),
    ],
)
def test_unqualified_runtime_leaves_confirmation_to_the_python_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str, value: object
) -> None:
    runtime = SimpleNamespace(
        available=True,
        compatible=True,
        manifest=object(),
        identity=SimpleNamespace(path=tmp_path / "hol-guard-runtime"),
        capabilities=SimpleNamespace(features=("native-hook-removal-presence-v1",)),
    )
    setattr(runtime, field, value)
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda: runtime)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    prompts: list[str] = []

    def read_phrase(prompt: str) -> str:
        prompts.append(prompt)
        return CONFIRMATION_PHRASE

    def unexpected_child(*_args: object, **_kwargs: object) -> None:
        pytest.fail("an unqualified runtime cannot confirm hook removal")

    monkeypatch.setattr(
        hook_removal_presence,
        "subprocess",
        SimpleNamespace(run=unexpected_child, SubprocessError=subprocess.SubprocessError),
    )
    monkeypatch.setattr("builtins.input", read_phrase)

    require_typed_presence(affected="codex")

    assert prompts == [f'Type "{CONFIRMATION_PHRASE}" to continue: ']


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


def test_summary_outage_excludes_diagnostics_and_preserves_backup(monkeypatch: pytest.MonkeyPatch) -> None:
    render = Mock(side_effect=RuntimeError("private runtime diagnostic"))
    monkeypatch.setattr(hook_removal_sweep, "removal_summary", render)
    report = {
        "status": "partial",
        "backup_dir": "copies",
        "harnesses": [{"harness": "pi", "error": "private diagnostic"}],
        "daemon": {"error": "private error"},
    }
    expected = {"status": "partial", "backup_dir": "copies", "harnesses": [{"harness": "pi"}]}
    assert json.loads(hook_removal.format_removal_summary(report)) == expected
    render.assert_called_once_with(expected)


def test_cli_hooks_remove_dry_run_lists_harness_without_edits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home, guard_home, settings = _write_settings(tmp_path)
    original = settings.read_bytes()
    assert main(_remove_args(home, guard_home, "--dry-run")) == 0
    assert "Dry run. Guard hooks would be removed from 1 app(s): claude-code." in capsys.readouterr().out
    assert settings.read_bytes() == original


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
    monkeypatch.setattr(hook_removal_preflight, "supports_removal_preflight", lambda: False)
    monkeypatch.setattr(hook_removal_presence, "_native_presence", lambda _affected, _plan: native_outcome)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _prompt="": CONFIRMATION_PHRASE)
    assert main(_remove_args(home, guard_home, "--json")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "removed"
    assert scan.call_count == (1 if native_outcome == 0 else 2)
    assert GUARD_COMMAND not in settings.read_text(encoding="utf-8")
    assert USER_COMMAND in settings.read_text(encoding="utf-8")


def test_finalize_without_an_answer_reports_only_copies_still_on_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The runtime can remove unchanged copies and then lose its answer; the
    # report must not name a copy that is gone.
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", lambda *args, **kwargs: None)
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    kept = backup_dir / "codex-1-config.toml"
    kept.write_text("x")
    entries = [
        {"harness": "codex", "original_path": str(tmp_path / "config.toml"), "backup_path": str(kept), "sha256": "a"},
        {
            "harness": "claude-code",
            "original_path": str(tmp_path / "settings.json"),
            "backup_path": str(backup_dir / "claude-code-2-settings.json"),
            "sha256": "b",
        },
    ]

    directory, files = finalize_backups(backup_dir, entries, stamp="20261101T000000Z")

    assert directory == backup_dir
    assert [item["backup_path"] for item in files] == [str(kept)]
    assert "sha256" not in files[0]
    kept.unlink()
    assert finalize_backups(backup_dir, entries, stamp="20261101T000000Z") == (None, [])
