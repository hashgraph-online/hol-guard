"""Runtime ownership changes reconcile only Guard-managed artifacts."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import codex_harness_client, native_harness_client, native_install_facts
from codex_plugin_scanner.guard import runtime_artifact_reconciliation as reconciliation
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.shim_refresh import ShimRefreshResult
from codex_plugin_scanner.guard.shims import package_shim_status
from tests.support.hook_launch_scan import launches_stale


class _Store:
    guard_source = "test"

    def __init__(self, guard_home: Path) -> None:
        self.guard_home = guard_home

    def list_managed_installs(self) -> list[dict[str, object]]:
        return [{"harness": "codex", "active": True}]


def test_reconcile_repairs_existing_artifacts_without_enrolling_new_managers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _Store(tmp_path / "guard")
    package_repairs: list[tuple[str, ...]] = []
    status_calls = {"count": 0}

    monkeypatch.setattr(
        reconciliation,
        "refresh_stale_harness_shims",
        lambda **_kwargs: ShimRefreshResult(refreshed=("codex",), unchanged=(), errors=()),
    )
    monkeypatch.setattr(
        reconciliation,
        "repair_failing_managed_harness_hooks",
        lambda *_args, **_kwargs: (("codex",), ()),
    )

    def package_status(_context: object) -> dict[str, object]:
        status_calls["count"] += 1
        if status_calls["count"] == 1:
            return {"installed_managers": ["npm"], "manager_details": []}
        return {
            "installed_managers": ["npm"],
            "manager_details": [{"manager": "npm", "integrity": "ok", "path_active": True}],
        }

    monkeypatch.setattr(reconciliation, "package_shim_status", package_status)
    monkeypatch.setattr(
        reconciliation,
        "repair_package_shims",
        lambda _context, *, managers: package_repairs.append(managers) or {"repaired": ["npm"]},
    )

    result = reconciliation.reconcile_runtime_artifacts(store, home_dir=tmp_path / "home")

    assert result.healthy is True
    assert result.changed is True
    assert result.refreshed_launchers == ("codex",)
    assert result.repaired_harnesses == ("codex",)
    assert result.repaired_package_managers == ("npm",)
    assert package_repairs == [("npm",)]


def test_reconcile_does_not_install_package_shims_without_an_existing_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _Store(tmp_path / "guard")
    monkeypatch.setattr(
        reconciliation,
        "refresh_stale_harness_shims",
        lambda **_kwargs: ShimRefreshResult(refreshed=(), unchanged=(), errors=()),
    )
    monkeypatch.setattr(
        reconciliation,
        "repair_failing_managed_harness_hooks",
        lambda *_args, **_kwargs: ((), ()),
    )
    monkeypatch.setattr(
        reconciliation,
        "package_shim_status",
        lambda _context: {"installed_managers": [], "detected_managers": ["npm"]},
    )
    monkeypatch.setattr(
        reconciliation,
        "repair_package_shims",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("must not enroll package managers")),
    )

    result = reconciliation.reconcile_runtime_artifacts(store, home_dir=tmp_path / "home")

    assert result.healthy is True
    assert result.changed is False


def test_reconcile_reports_failed_readback_instead_of_claiming_ready(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _Store(tmp_path / "guard")
    monkeypatch.setattr(
        reconciliation,
        "refresh_stale_harness_shims",
        lambda **_kwargs: ShimRefreshResult(
            refreshed=(),
            unchanged=(),
            errors=("codex: write failed",),
        ),
    )
    monkeypatch.setattr(
        reconciliation,
        "repair_failing_managed_harness_hooks",
        lambda *_args, **_kwargs: ((), ("codex",)),
    )
    monkeypatch.setattr(
        reconciliation,
        "package_shim_status",
        lambda _context: {
            "installed_managers": ["npm"],
            "manager_details": [{"manager": "npm", "integrity": "tampered", "path_active": True}],
        },
    )
    monkeypatch.setattr(
        reconciliation,
        "repair_package_shims",
        lambda *_args, **_kwargs: {"repaired": []},
    )

    result = reconciliation.reconcile_runtime_artifacts(store, home_dir=tmp_path / "home")

    assert result.healthy is False
    assert result.failed_harnesses == ("codex",)
    assert "launcher:codex: write failed" in result.errors
    assert "package:npm:integrity" in result.errors


@pytest.mark.parametrize("harness", ["pi", "omp"])
def test_managed_extension_refresh_supplies_the_rendering_runtime(
    harness: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import extension_runtime

    store = _Store(tmp_path / "guard")
    install = {"harness": harness, "active": True}
    store.list_managed_installs = lambda: [install, {"harness": "omp" if harness == "pi" else "pi", "active": False}]
    home = (tmp_path / "home").resolve()

    def reconcile(op: str, context: HarnessContext, **fields: object) -> dict[str, object]:
        assert op == "reconcile_managed_hooks"
        assert context.home_dir == home
        assert fields["candidate"] == {"harness": harness, "workspace": None, "facts": {}}
        assert fields["runtime"] == {"rendering": "current"}
        return {"repaired": [harness], "failed": []}

    monkeypatch.setattr(native_install_facts, "install_facts", lambda *_args: {})
    monkeypatch.setattr(extension_runtime, "extension_runtime", lambda: {"rendering": "current"})
    monkeypatch.setattr(native_harness_client, "ask", reconcile)

    assert reconciliation.repair_failing_managed_harness_hooks(store, home_dir=home) == ((harness,), ())


def test_harness_repair_preserves_stored_workspace_scope(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "workspace"
    store = _Store(tmp_path / "guard")
    store.list_managed_installs = lambda: [{"harness": "codex", "active": True, "workspace": str(workspace)}]
    observed: list[Path | None] = []

    def facts(context: HarnessContext, _harnesses: tuple[str, ...]) -> dict[str, object]:
        observed.append(context.workspace_dir)
        return {}

    def reconcile(op: str, _context: HarnessContext, **fields: object) -> dict[str, object]:
        assert op == "reconcile_managed_hooks"
        assert fields["candidate"] == {"harness": "codex", "workspace": str(workspace), "facts": {}}
        return {"repaired": ["codex"], "failed": []}

    monkeypatch.setattr(native_install_facts, "install_facts", facts)
    monkeypatch.setattr(codex_harness_client, "live_hook_fields", lambda _context: ({}, 10.0))
    monkeypatch.setattr(native_harness_client, "ask", reconcile)

    repaired, failed = reconciliation.repair_failing_managed_harness_hooks(
        store,
        home_dir=tmp_path / "home",
    )

    assert repaired == ("codex",)
    assert failed == ()
    assert observed == [workspace.resolve()]


def test_managed_repair_keeps_each_harness_in_its_own_request(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = _Store(tmp_path / "guard")
    store.list_managed_installs = lambda: [
        {"harness": "antigravity", "active": True},
        {"harness": "muse", "active": True},
    ]
    calls: list[tuple[str, float]] = []

    def reconcile(op: str, _context: HarnessContext, *, timeout_seconds: float, **fields: object) -> dict[str, object]:
        assert op == "reconcile_managed_hooks"
        candidate = fields["candidate"]
        assert isinstance(candidate, dict)
        harness = candidate["harness"]
        calls.append((harness, timeout_seconds))
        if harness == "antigravity":
            raise TimeoutError("resident did not respond")
        return {"repaired": [harness], "failed": []}

    from codex_plugin_scanner.guard.cli.native_managed_install import managed_install_timeout

    monkeypatch.setattr(native_install_facts, "install_facts", lambda *_args: {})
    monkeypatch.setattr(native_harness_client, "ask", reconcile)

    assert reconciliation.repair_failing_managed_harness_hooks(store, home_dir=tmp_path) == (
        ("muse",),
        ("antigravity",),
    )
    assert calls == [(name, managed_install_timeout((name,))) for name in ("antigravity", "muse")]


def test_reconcile_reports_inactive_package_shim(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _Store(tmp_path / "guard")
    monkeypatch.setattr(
        reconciliation,
        "refresh_stale_harness_shims",
        lambda **_kwargs: ShimRefreshResult(refreshed=(), unchanged=(), errors=()),
    )
    monkeypatch.setattr(
        reconciliation,
        "repair_failing_managed_harness_hooks",
        lambda *_args, **_kwargs: ((), ()),
    )
    monkeypatch.setattr(
        reconciliation,
        "package_shim_status",
        lambda _context: {
            "installed_managers": ["npm"],
            "manager_details": [{"manager": "npm", "integrity": "ok", "path_active": False}],
        },
    )
    monkeypatch.setattr(
        reconciliation,
        "repair_package_shims",
        lambda *_args, **_kwargs: {"repaired": [], "path_repair_required": ["npm"]},
    )

    result = reconciliation.reconcile_runtime_artifacts(store, home_dir=tmp_path / "home")

    assert result.healthy is False
    assert result.errors == ("package:npm:path_inactive",)


def test_reconcile_projects_profile_activation_for_daemon_health(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _Store(tmp_path / "guard")
    monkeypatch.setattr(
        reconciliation,
        "refresh_stale_harness_shims",
        lambda **_kwargs: ShimRefreshResult(refreshed=(), unchanged=(), errors=()),
    )
    monkeypatch.setattr(
        reconciliation,
        "repair_failing_managed_harness_hooks",
        lambda *_args, **_kwargs: ((), ()),
    )
    raw_status = {
        "path_status": "restart_required",
        "shell_profile_configured": True,
        "installed_managers": ["npm"],
        "manager_details": [{"manager": "npm", "integrity": "ok", "path_active": False}],
    }
    projected_status = {
        **raw_status,
        "path_status": "in_path",
        "path_active": True,
        "manager_details": [{"manager": "npm", "integrity": "ok", "path_active": True}],
    }
    monkeypatch.setattr(reconciliation, "package_shim_status", lambda _context: raw_status)
    monkeypatch.setattr(reconciliation, "package_shim_dashboard_status", lambda _context: projected_status)
    monkeypatch.setattr(
        reconciliation,
        "repair_package_shims",
        lambda *_args, **_kwargs: {"repaired": []},
    )

    result = reconciliation.reconcile_runtime_artifacts(store, home_dir=tmp_path / "home")

    assert result.healthy is True
    assert result.errors == ()


def test_reconcile_reports_unreadable_existing_package_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _Store(tmp_path / "guard")
    monkeypatch.setattr(
        reconciliation,
        "refresh_stale_harness_shims",
        lambda **_kwargs: ShimRefreshResult(refreshed=(), unchanged=(), errors=()),
    )
    monkeypatch.setattr(
        reconciliation,
        "repair_failing_managed_harness_hooks",
        lambda *_args, **_kwargs: ((), ()),
    )
    monkeypatch.setattr(
        reconciliation,
        "package_shim_status",
        lambda _context: {
            "manifest_state": "unreadable",
            "installed_managers": [],
        },
    )
    monkeypatch.setattr(
        reconciliation,
        "repair_package_shims",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("must not infer managers")),
    )

    result = reconciliation.reconcile_runtime_artifacts(store, home_dir=tmp_path / "home")

    assert result.healthy is False
    assert result.changed is False
    assert result.errors == ("package:manifest:unreadable",)


def test_package_shim_status_distinguishes_absent_and_unreadable_manifests(
    tmp_path: Path,
) -> None:
    home_dir = tmp_path / "home"
    guard_home = tmp_path / "guard-home"
    context = HarnessContext(home_dir=home_dir, workspace_dir=None, guard_home=guard_home)

    assert package_shim_status(context)["manifest_state"] == "absent"

    manifest_path = guard_home / "package-shims" / "manifest.json"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text("{not-json", encoding="utf-8")

    status = package_shim_status(context)

    assert status["manifest_state"] == "unreadable"
    assert status["installed_managers"] == []


_OLD_DIGEST = "a" * 64
_NEW_DIGEST = "b" * 64


def _pinned_config(path: Path, digest: str) -> Path:
    path.write_text(
        '{"hooks": {"PreToolUse": [{"command": "/g/native-runtime/'
        + digest
        + '/hol-guard-runtime bounded-hook-bridge"}]}}',
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize(("pinned", "expected"), [(_OLD_DIGEST, True), (_NEW_DIGEST, False)])
def test_harness_scan_flags_a_hook_config_naming_an_older_runtime(
    tmp_path: Path,
    pinned: str,
    expected: bool,
) -> None:
    config = _pinned_config(tmp_path / "config.json", pinned)
    install = {"harness": "zcode", "active": True, "manifest": {"config_path": str(config)}}
    assert _stale(install, _NEW_DIGEST) is expected


def test_a_source_install_never_repins_hook_configs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(reconciliation.sys, "frozen", raising=False)

    assert reconciliation._current_durable_runtime_digest() is None
    assert not _stale({"manifest": {"config_path": "/missing"}}, None)


def _stale(install: dict[str, object], digest: str | None) -> bool:
    return launches_stale("zcode", install, Path("/nonexistent-guard"), digest=digest)


def test_a_windows_escaped_pin_is_read(tmp_path: Path) -> None:
    config = tmp_path / "config.json"
    config.write_text(
        '{"command": "C:\\\\g\\\\native-runtime\\\\' + _OLD_DIGEST + '\\\\hol-guard-runtime.exe"}', encoding="utf-8"
    )

    assert _stale({"manifest": {"config_path": str(config)}}, _NEW_DIGEST)
    assert not _stale({"manifest": {"config_path": str(config)}}, _OLD_DIGEST)


def test_a_hook_artifact_outside_config_path_is_read(tmp_path: Path) -> None:
    hook = _pinned_config(tmp_path / "pretool.sh", _OLD_DIGEST)
    yaml_config = tmp_path / "hermes.yaml"
    yaml_config.write_text("guard: managed\n", encoding="utf-8")
    manifest = {
        "config_path": str(yaml_config),
        "pretool_hook_path": str(hook),
        "files": [{"path": str(hook)}],
    }

    assert _stale({"manifest": manifest}, _NEW_DIGEST)
    assert not _stale({"manifest": {"config_path": str(yaml_config)}}, _NEW_DIGEST)
