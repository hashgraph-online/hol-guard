"""Local protection recovery must restore hooks and evidence in one pass."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ci.native_daemon_harness import NativeGuardDaemon
from codex_plugin_scanner.guard.approvals import _live_hook_verification
from codex_plugin_scanner.guard.cli.install_commands import (
    _grok_hook_command_is_guard,
    _grok_protection_checks,
    apply_managed_install,
    grok_hooks_protection_ready,
)
from codex_plugin_scanner.guard.cli.native_install_checks import grok_runtime_hooks_verified
from codex_plugin_scanner.guard.cloud_control.server_control_connect_flow import (
    _repair_command_activity_persistence_health,
)
from codex_plugin_scanner.guard.diagnostics_bridge import shell_command as _shell_command
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.runtime_artifact_reconciliation import (
    repair_failing_managed_harness_hooks,
)
from codex_plugin_scanner.guard.store import GuardStore
from tests import harness_ops_support as harness_support
from tests.managed_install_proof_support import (
    bind_managed_install_proof,
    verify_managed_install_proof,
)

from .grok_test_support import grok_hook_command_parts, grok_paths

_NOW = datetime(2026, 8, 17, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _clear_grok_home(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROK_HOME", raising=False)


def _ctx(tmp_path: Path) -> HarnessContext:
    """Match the machine-wide installs registered with workspace=None in these tests."""
    return HarnessContext(
        home_dir=tmp_path / "home",
        workspace_dir=None,
        guard_home=tmp_path / "guard-home",
    )


def _native_grok_command(context: HarnessContext) -> str:
    """Use the real generated bridge rather than a non-executable marker command."""
    return _shell_command(grok_hook_command_parts(context))


def _stale_pretool_payload() -> dict[str, object]:
    return {
        "hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "true", "timeout": 30}]},
                {
                    "matcher": "run_terminal_command",
                    "hooks": [{"type": "command", "command": "true", "timeout": 30}],
                },
            ]
        }
    }


def _write_intercepting_grok_hooks(context: HarnessContext) -> None:
    hooks_dir = context.home_dir / ".grok" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    command = _native_grok_command(context)
    (hooks_dir / "hol-guard-pretooluse.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {"hooks": [{"type": "command", "command": command, "timeout": 30}]},
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    observe = {"hooks": [{"type": "command", "command": command, "timeout": 15}]}
    (hooks_dir / "hol-guard-prompt.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "UserPromptSubmit": [observe],
                    "SubagentStart": [observe],
                    "SessionStart": [observe],
                }
            }
        ),
        encoding="utf-8",
    )


def test_live_grok_hooks_pass_when_managed_config_is_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _ctx(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: ctx.home_dir)
    _write_intercepting_grok_hooks(ctx)
    store = GuardStore(ctx.guard_home, prime_policy_integrity=False)
    store.set_managed_install("grok", True, None, {"harness": "grok", "active": True}, "2026-08-17T12:00:00+00:00")

    assert grok_hooks_protection_ready(ctx) is False
    assert grok_runtime_hooks_verified(ctx) is True
    assert _live_hook_verification(store.list_managed_installs(), store) == {"grok": True}


def test_repair_restores_missing_grok_managed_config_when_hooks_already_intercept(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _ctx(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: ctx.home_dir)
    _write_intercepting_grok_hooks(ctx)
    store = GuardStore(ctx.guard_home, prime_policy_integrity=False)
    store.set_managed_install("grok", True, None, {"harness": "grok", "active": True}, "2026-08-17T12:00:00+00:00")
    managed = ctx.home_dir / ".grok" / "config.toml"
    assert managed.is_file() is False
    assert grok_hooks_protection_ready(ctx) is False
    assert grok_runtime_hooks_verified(ctx) is True

    repaired, failed = repair_failing_managed_harness_hooks(store)

    assert failed == ()
    assert repaired == ("grok",)
    assert managed.is_file() is True
    assert grok_hooks_protection_ready(ctx) is True
    assert _live_hook_verification(store.list_managed_installs(), store) == {"grok": True}


def test_live_grok_hooks_reject_empty_observe_events(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _ctx(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: ctx.home_dir)
    hooks_dir = ctx.home_dir / ".grok" / "hooks"
    hooks_dir.mkdir(parents=True)
    (hooks_dir / "hol-guard-pretooluse.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": _native_grok_command(ctx),
                                    "timeout": 30,
                                }
                            ]
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    (hooks_dir / "hol-guard-prompt.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "UserPromptSubmit": [],
                    "SubagentStart": [],
                    "SessionStart": [],
                }
            }
        ),
        encoding="utf-8",
    )
    (ctx.home_dir / ".grok" / "managed_config.toml").write_text(
        "# BEGIN HOL GUARD MANAGED GROK\n[permission]\n"
        'deny = ["Read(**/.grok/auth/**)"]\n# END HOL GUARD MANAGED GROK\n',
        encoding="utf-8",
    )
    store = GuardStore(ctx.guard_home, prime_policy_integrity=False)
    store.set_managed_install("grok", True, None, {"harness": "grok", "active": True}, _NOW.isoformat())
    assert grok_hooks_protection_ready(ctx) is False


def test_live_grok_hooks_reject_managed_rule_outside_block(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _ctx(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: ctx.home_dir)
    hooks_dir = ctx.home_dir / ".grok" / "hooks"
    hooks_dir.mkdir(parents=True)
    command_hook = {"hooks": [{"type": "command", "command": _native_grok_command(ctx), "timeout": 15}]}
    (hooks_dir / "hol-guard-pretooluse.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": _native_grok_command(ctx),
                                    "timeout": 30,
                                }
                            ]
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    (hooks_dir / "hol-guard-prompt.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "UserPromptSubmit": [command_hook],
                    "SubagentStart": [command_hook],
                    "SessionStart": [command_hook],
                }
            }
        ),
        encoding="utf-8",
    )
    (ctx.home_dir / ".grok" / "managed_config.toml").write_text(
        'deny = ["Read(**/.grok/auth/**)"]\n'
        "# BEGIN HOL GUARD MANAGED GROK\n"
        "# Read(**/.grok/auth/**)\n"
        "# END HOL GUARD MANAGED GROK\n",
        encoding="utf-8",
    )
    store = GuardStore(ctx.guard_home, prime_policy_integrity=False)
    store.set_managed_install("grok", True, None, {"harness": "grok", "active": True}, _NOW.isoformat())
    assert grok_hooks_protection_ready(ctx) is False


def test_grok_hook_command_rejects_placeholder_invocations(tmp_path: Path) -> None:
    assert _grok_hook_command_is_guard(_native_grok_command(_ctx(tmp_path))) is True
    assert _grok_hook_command_is_guard("hol-guard hook grok") is False
    assert _grok_hook_command_is_guard("echo hol-guard hook") is False
    assert _grok_hook_command_is_guard("true") is False


def test_grok_managed_config_is_active_only_for_the_installed_permission_floor(tmp_path: Path) -> None:
    """The native check accepts the installed config; its rejections are Rust unit tests."""
    context = _ctx(tmp_path)
    harness_support.install("grok", context)
    config = grok_paths(context)["config"]
    assert _grok_protection_checks(context)["managed_config_installed"] is True
    config.write_text(
        "# BEGIN HOL GUARD MANAGED GROK\n[permission]\n"
        'deny = ["Read(**/.grok/auth/**)"]\n# END HOL GUARD MANAGED GROK\n',
        encoding="utf-8",
    )
    assert _grok_protection_checks(context)["managed_config_installed"] is False


def test_live_grok_hooks_reject_placeholder_command_and_marker_only_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _ctx(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: ctx.home_dir)
    hooks_dir = ctx.home_dir / ".grok" / "hooks"
    hooks_dir.mkdir(parents=True)
    (hooks_dir / "hol-guard-pretooluse.json").write_text(
        json.dumps({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "true"}]}]}}),
        encoding="utf-8",
    )
    (hooks_dir / "hol-guard-prompt.json").write_text(
        json.dumps({"hooks": {"UserPromptSubmit": []}}),
        encoding="utf-8",
    )
    (ctx.home_dir / ".grok" / "managed_config.toml").write_text(
        "# BEGIN HOL GUARD MANAGED GROK\n# END HOL GUARD MANAGED GROK\n",
        encoding="utf-8",
    )
    store = GuardStore(ctx.guard_home, prime_policy_integrity=False)
    store.set_managed_install("grok", True, None, {"harness": "grok", "active": True}, "2026-08-17T12:00:00+00:00")

    assert grok_hooks_protection_ready(ctx) is False
    assert _live_hook_verification(store.list_managed_installs(), store) == {"grok": False}


def test_live_grok_hooks_fail_stale_matchers_even_when_sha_proof_matches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _ctx(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: ctx.home_dir)
    hooks_dir = ctx.home_dir / ".grok" / "hooks"
    hooks_dir.mkdir(parents=True)
    pretool = hooks_dir / "hol-guard-pretooluse.json"
    pretool.write_text(json.dumps(_stale_pretool_payload()), encoding="utf-8")
    (hooks_dir / "hol-guard-prompt.json").write_text(
        json.dumps({"hooks": {"UserPromptSubmit": []}}),
        encoding="utf-8",
    )
    managed = ctx.home_dir / ".grok" / "managed_config.toml"
    managed.write_text("# BEGIN HOL GUARD MANAGED GROK\n# END HOL GUARD MANAGED GROK\n", encoding="utf-8")
    manifest = bind_managed_install_proof(
        {
            "config_path": str(managed),
            "pretool_hook_path": str(pretool),
        },
        ctx,
    )
    assert verify_managed_install_proof(manifest, ctx) is True
    store = GuardStore(ctx.guard_home, prime_policy_integrity=False)
    store.set_managed_install("grok", True, None, manifest, "2026-08-17T12:00:00+00:00")

    assert grok_hooks_protection_ready(ctx) is False
    assert _live_hook_verification(store.list_managed_installs(), store) == {"grok": False}


def test_grok_install_proof_covers_hooks_and_managed_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _ctx(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: ctx.home_dir)
    store = GuardStore(ctx.guard_home, prime_policy_integrity=False)
    payload = apply_managed_install(
        "install",
        "grok",
        False,
        ctx,
        store,
        None,
        "2026-08-17T12:00:00+00:00",
    )
    managed_install = payload["managed_install"]
    assert isinstance(managed_install, dict)
    manifest = managed_install["manifest"]
    assert isinstance(manifest, dict)
    assert grok_hooks_protection_ready(ctx) is True
    assert verify_managed_install_proof(manifest, ctx) is True
    assert _live_hook_verification(store.list_managed_installs(), store) == {"grok": True}
    artifacts = manifest["protection_artifact_proof"]["artifacts"]
    assert isinstance(artifacts, list)
    artifact_paths = {Path(item["path"]) for item in artifacts if isinstance(item, dict)}
    grok_home = (ctx.home_dir / ".grok").resolve()
    assert grok_home / "config.toml" in artifact_paths
    assert grok_home / "hooks" / "hol-guard-pretooluse.json" in artifact_paths
    assert grok_home / "hooks" / "hol-guard-prompt.json" in artifact_paths


def test_one_pass_repair_restores_stale_grok_hooks_and_command_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _ctx(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: ctx.home_dir)
    store = GuardStore(ctx.guard_home, prime_policy_integrity=False)
    apply_managed_install("install", "grok", False, ctx, store, None, "2026-08-17T12:00:00+00:00")
    pretool = ctx.home_dir / ".grok" / "hooks" / "hol-guard-pretooluse.json"
    pretool.write_text(json.dumps(_stale_pretool_payload()), encoding="utf-8")
    (ctx.home_dir / ".grok" / "config.toml").unlink()
    store.record_command_activity_persistence_failure(error_code="post_record_failed", occurred_at=_NOW)
    store.record_command_activity_persistence_failure(error_code="shadow_evaluation_failed", occurred_at=_NOW)
    store.record_command_activity_persistence_failure(error_code="maintenance_failed", occurred_at=_NOW)
    assert grok_hooks_protection_ready(ctx) is False
    assert store.get_command_activity_persistence_health().active_error_count == 3

    _, failed_hooks = repair_failing_managed_harness_hooks(store)
    _repair_command_activity_persistence_health(store)
    store.maintain_command_activity(now=_NOW, detail_retain_days=30)

    assert failed_hooks == ()
    assert grok_hooks_protection_ready(ctx) is True
    assert _live_hook_verification(store.list_managed_installs(), store) == {"grok": True}
    assert store.get_command_activity_persistence_health().active_error_count == 0
    assert (ctx.home_dir / ".grok" / "config.toml").is_file()
    assert "matcher" not in json.loads(pretool.read_text(encoding="utf-8"))["hooks"]["PreToolUse"][0]


def test_repair_clears_persistence_error_without_a_native_policy_evaluation(tmp_path: Path) -> None:
    # The probe must not depend on a policy evaluation: the daemon's resident
    # pre-tool lane cannot produce one bound to command extensions, so a probe
    # that required it left a degraded flag nobody could clear.
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    store.record_command_activity_persistence_failure(error_code="pre_record_failed", occurred_at=_NOW)

    _repair_command_activity_persistence_health(store)

    health = store.get_command_activity_persistence_health()
    assert health.active_error_count == 0
    assert health.persistence_error_count == 1
    assert health.last_error_code == "pre_record_failed"
    assert store.count_command_activities() == 0


@pytest.mark.parametrize("fail_maintenance", [False, True], ids=["probe", "maintenance"])
def test_native_decision_stream_repair_clears_health_only_after_success(tmp_path: Path, fail_maintenance: bool) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    store.record_command_activity_persistence_failure(error_code="pre_record_failed", occurred_at=_NOW)
    with store._connect() as connection:
        if fail_maintenance:
            connection.execute(
                "create trigger fail_activity before update of maintenance_error_active "
                "on command_activity_health_active "
                "when new.maintenance_error_active = 0 begin select raise(abort, 'maintenance failed'); end"
            )
        else:
            connection.execute(
                "create trigger fail_activity before insert on command_activity "
                "begin select raise(abort, 'write failed'); end"
            )
    daemon = NativeGuardDaemon(store)
    daemon.start()
    try:
        request = urllib.request.Request(
            f"{daemon.base_url}/v1/protection/repair",
            data=json.dumps({"check_id": "decision_stream"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Guard-Token": daemon.auth_token},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(request, timeout=5)
        with error.value as response:
            assert response.code == 409
            assert json.load(response)["check_reasons"] == {"decision_stream": "decision_stream_health_unavailable"}
        health = store.get_command_activity_persistence_health()
        assert health.active_error_count == 1
        assert health.last_error_code == ("maintenance_failed" if fail_maintenance else "pre_record_failed")

        with store._connect() as connection:
            connection.execute("drop trigger fail_activity")
        with urllib.request.urlopen(request, timeout=5) as response:
            assert response.status == 200
            assert json.load(response)["repaired"] is True
        assert store.get_command_activity_persistence_health().active_error_count == 0
        assert store.count_command_activities() == 0
    finally:
        daemon.stop()


@pytest.mark.parametrize(("age_minutes", "expected_errors"), [(0, 1), (11, 0)])
def test_native_runtime_snapshot_repairs_evidence_after_the_quiet_period(
    tmp_path: Path, age_minutes: int, expected_errors: int
) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    occurred_at = datetime.now(timezone.utc) - timedelta(minutes=age_minutes)
    store.record_command_activity_persistence_failure(error_code="pre_record_failed", occurred_at=occurred_at)
    daemon = NativeGuardDaemon(store, home_dir=tmp_path)
    daemon.start()
    try:
        request = urllib.request.Request(
            f"{daemon.base_url}/v1/runtime?include_receipts=false&include_items=false",
            headers={"X-Guard-Token": daemon.auth_token},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            assert response.status == 200
        assert store.get_command_activity_persistence_health().active_error_count == expected_errors
        assert store.count_command_activities() == 0
    finally:
        daemon.stop()


def test_daemon_ownership_change_repairs_stale_managed_grok_hooks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _ctx(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: ctx.home_dir)
    store = GuardStore(ctx.guard_home, prime_policy_integrity=False)
    apply_managed_install("install", "grok", False, ctx, store, None, "2026-08-17T12:00:00+00:00")
    pretool = ctx.home_dir / ".grok" / "hooks" / "hol-guard-pretooluse.json"
    pretool.write_text(json.dumps(_stale_pretool_payload()), encoding="utf-8")
    (ctx.home_dir / ".grok" / "config.toml").unlink()
    assert grok_hooks_protection_ready(ctx) is False

    # The production daemon (with its workers) reconciles managed hooks
    # before it reports ready.
    daemon = NativeGuardDaemon(store, home_dir=ctx.home_dir, workers=True)
    daemon.start()
    try:
        assert grok_hooks_protection_ready(ctx) is True
        assert _live_hook_verification(store.list_managed_installs(), store) == {"grok": True}
    finally:
        daemon.stop()
