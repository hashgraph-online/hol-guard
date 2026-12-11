from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest
import tomllib

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import hook_removal_sweep
from codex_plugin_scanner.guard.approval_gate import ApprovalGateError
from codex_plugin_scanner.guard.cli.commands_lifecycle_gate import lifecycle_gate_requirement
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.harness_disconnect_gate import disconnect_requires_fresh_authenticator
from codex_plugin_scanner.guard.hook_removal import remove_all_guard_hooks
from codex_plugin_scanner.guard.hook_removal_presence import CONFIRMATION_PHRASE, require_typed_presence
from codex_plugin_scanner.guard.hook_removal_sweep import finalize_backups, sweep_config_file
from codex_plugin_scanner.guard.store import GuardStore
from tests.codex_toml_support import dump_toml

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


def test_sweep_dry_run_does_not_write_and_json_rewrite_preserves_other_keys(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(_claude_settings()))
    before = path.read_bytes()
    assert sweep_config_file(path, dry_run=True).removed == 2
    assert path.read_bytes() == before
    result = sweep_config_file(path, dry_run=False)
    assert result.wrote and result.removed == 2
    written = json.loads(path.read_text())
    assert written["model"] == "opus"
    assert GUARD_COMMAND not in path.read_text()
    assert USER_COMMAND in path.read_text()


def test_sweep_toml_is_lossless_or_refused(tmp_path: Path) -> None:
    payload = {
        "model": "gpt",
        "projects": {"/work": {"trust_level": "trusted"}},
        "hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": GUARD_COMMAND}]}]},
    }
    path = tmp_path / "config.toml"
    path.write_text(dump_toml(payload))
    result = sweep_config_file(path, dry_run=False)
    assert result.removed == 1 and result.wrote
    reloaded = tomllib.loads(path.read_text())
    assert reloaded == {"model": "gpt", "projects": {"/work": {"trust_level": "trusted"}}}


def test_sweep_refuses_unparseable_files(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text("{not json")
    result = sweep_config_file(path, dry_run=False)
    assert result.removed == 0 and result.error == "unparseable"
    assert path.read_text() == "{not json"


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
            feature: str, command: str, request: Mapping[str, object], *, output_limit: int, timeout_seconds: float
        ) -> dict[str, object] | None:
            if request["op"] == "report":
                return None
            return native_answer(feature, command, request, output_limit=output_limit, timeout_seconds=timeout_seconds)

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
    report = remove_all_guard_hooks(context=context, store=GuardStore(context.guard_home))

    assert report["status"] == "removed"
    assert seen_backups == [original]


def test_native_removal_keeps_progress_without_replaying_an_unanswered_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import hook_removal

    context = _context(tmp_path)
    plans = [hook_removal.HarnessPlan(harness, hook_count=1) for harness in ("claude-code", "codex", "cursor")]
    copy = tmp_path / "settings.backup"
    copy.write_text("original")
    copied = {
        "harness": "claude-code",
        "original_path": str(tmp_path / "settings"),
        "backup_path": str(copy),
        "sha256": "a" * 64,
    }
    calls: list[tuple[str, list[str]]] = []

    def target(_context, _store, harness: str, *, skip: list[str], **_kwargs):
        calls.append((harness, skip))
        if harness == "codex":
            raise TimeoutError("native reply lost")
        assert harness == "claude-code"
        return {"adapter_uninstall": "ok", "swept_hook_count": 1, "sweep_errors": []}, [copied]

    def report(_context, outcomes: list[dict[str, object]]) -> dict[str, object]:
        assert [outcome["adapter_uninstall"] for outcome in outcomes] == ["ok", "error", "skipped"]
        return {"status": "partial", "removed_hook_count": 1, "affected_harness_count": 1, "remaining": []}

    monkeypatch.setattr(hook_removal, "plan_hook_removal", lambda *_args: plans)
    monkeypatch.setattr(hook_removal, "_supports_native_targets", lambda: True)
    monkeypatch.setattr(hook_removal, "_native_target", target)
    monkeypatch.setattr(hook_removal, "removal_report", report)
    monkeypatch.setattr(hook_removal, "_legacy_target", lambda *_a, **_k: pytest.fail("mutation replayed"))
    monkeypatch.setattr(hook_removal, "finalize_backups", lambda *_a, **_k: pytest.fail("backups pruned"))

    result = remove_all_guard_hooks(context=context, store=cast("GuardStore", object()))

    assert result["status"] == "partial"
    assert result["removed_hook_count"] == 1
    assert result["backups"] == [{key: value for key, value in copied.items() if key != "sha256"}]
    assert calls == [("claude-code", []), ("codex", [copied["original_path"]])]


def test_native_target_preserves_managed_uninstall_fields_and_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import hook_removal, native_harness_client, native_install_facts, native_owned

    context = _context(tmp_path)
    store = cast("GuardStore", SimpleNamespace(guard_source="caller"))
    monkeypatch.setattr(native_owned, "owner_request", lambda *_a, **_k: {"client_pid": 17})
    monkeypatch.setattr(
        native_install_facts,
        "install_facts",
        lambda *_a, **_k: {"source": "default", "now": "delegated", "delegates": {"codex": True}},
    )

    def ask(op: str, received: HarnessContext, **fields: object) -> dict[str, object]:
        assert (op, received, fields["harness"]) == ("hook_removal_target", context, "paseo")
        assert fields["client_pid"] == 17
        assert fields["delegates"] == {"codex": True}
        assert fields["source"] == "caller"
        assert fields["now"] == "2026-11-18T00:00:00+00:00"
        return {
            "result": {
                "adapter_uninstall": "error",
                "adapter_failure": {"kind": "transition", "reason": "pending_transition"},
            },
            "backups": [],
        }

    monkeypatch.setattr(native_harness_client, "ask", ask)
    result, backups = hook_removal._native_target(
        context, store, "paseo", stamp="20261118T000000Z", now="2026-11-18T00:00:00+00:00", skip=[]
    )
    assert result == {
        "adapter_uninstall": "error",
        "adapter_error": "TransitionError: Runtime transition requires recovery: pending_transition",
    }
    assert backups == []


def test_packaged_native_removal_updates_the_store_and_preserves_the_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import hook_removal

    if not hook_removal._supports_native_targets():
        pytest.skip("runtime does not support the native removal target")
    context = _context(tmp_path)
    config = context.home_dir / ".claude" / "settings.json"
    config.parent.mkdir()
    config.write_text(json.dumps(_claude_settings()))
    original = config.read_bytes()
    store = GuardStore(context.guard_home)
    store.set_managed_install("claude-code", True, None, {}, "2026-11-18T00:00:00+00:00")
    revision = store.managed_install_revision()
    monkeypatch.setattr(hook_removal, "_legacy_target", lambda *_args, **_kwargs: pytest.fail("legacy path invoked"))

    report = remove_all_guard_hooks(context=context, store=store)

    assert report["status"] == "removed"
    assert report["remaining"] == []
    assert store.managed_install_revision() == revision + 1
    assert store.list_managed_installs()[0]["active"] is False
    journal = context.guard_home / "managed/codex/authority-mutations.jsonl"
    events = [json.loads(line) for line in journal.read_text().splitlines()]
    uninstall = [event for event in events if event["actor"] == "managed.uninstall"]
    assert uninstall[0]["operation"] == "begin"
    assert uninstall[-1]["operation"] == "committed"
    assert uninstall[0]["operation_id"] == uninstall[-1]["operation_id"]
    assert GUARD_COMMAND not in config.read_text()
    assert USER_COMMAND in config.read_text()
    backups = report["backups"]
    assert isinstance(backups, list) and len(backups) == 1
    assert Path(str(backups[0]["backup_path"])).read_bytes() == original


def test_remove_all_skips_harness_when_backup_fails(tmp_path: Path) -> None:
    context = _context(tmp_path)
    claude = context.home_dir / ".claude"
    claude.mkdir()
    settings = claude / "settings.json"
    settings.write_text(json.dumps(_claude_settings()))
    original = settings.read_bytes()

    store = GuardStore(context.guard_home)
    # A file where the backups folder belongs: no copy can be written.
    (context.guard_home / "backups").write_text("")
    report = remove_all_guard_hooks(context=context, store=store)

    assert report["status"] == "partial"
    assert settings.read_bytes() == original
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


def test_cli_hooks_remove_with_typed_phrase_on_tty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home, guard_home, settings = _write_settings(tmp_path)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _prompt="": CONFIRMATION_PHRASE)
    assert main(_remove_args(home, guard_home, "--json")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "removed"
    assert GUARD_COMMAND not in settings.read_text()
    assert USER_COMMAND in settings.read_text()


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
