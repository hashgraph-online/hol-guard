from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_daemon_manage as manager
from codex_plugin_scanner.guard.runtime_health import runtime_repair


def test_repair_restarts_authenticated_older_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    retired: list[Path] = []
    events: list[str] = []

    @contextmanager
    def lifecycle_lock(_home: Path, *, deadline: float | None = None):
        events.append("lock-enter")
        yield
        events.append("lock-exit")

    monkeypatch.setattr(
        runtime_repair,
        "verified_live_guard_daemon_identity",
        lambda _home: {"package_version": "3.0.18", "runtime_fingerprint": "older"},
    )
    monkeypatch.setattr(runtime_repair, "_guard_daemon_start_lock", lifecycle_lock)
    monkeypatch.setattr(runtime_repair, "_verified_live_runtime", lambda _state: None)
    monkeypatch.setattr(
        runtime_repair,
        "repair_approval_center_locator",
        lambda _home: {"repaired": True, "cleared": []},
    )
    monkeypatch.setattr(
        runtime_repair,
        "retire_all_guard_daemons_for_home",
        lambda home: retired.append(home) or [321],
    )
    monkeypatch.setattr(runtime_repair, "guard_daemon_retirement_is_complete", lambda _home: True)
    monkeypatch.setattr(runtime_repair, "clear_guard_daemon_state", lambda _home: None)
    monkeypatch.setattr(runtime_repair, "__version__", "3.0.34")
    monkeypatch.setattr(
        runtime_repair,
        "ensure_guard_daemon_after_update",
        lambda _home, *, home_dir: events.append("ensure") or "http://127.0.0.1:5474",
    )

    result = runtime_repair.repair_guard_daemon_runtime(guard_home, home_dir=home_dir)

    assert result["runtime_status"] == "restarted"
    assert result["daemon_version"] == "3.0.18"
    assert result["cli_version"] == "3.0.34"
    assert result["retired"] == [321]
    assert retired == [guard_home]
    assert events == ["lock-enter", "ensure", "lock-exit"]
    assert result["cursor_hook_rebind"] == "stable_frozen_cli_unavailable"


def test_repair_retains_authenticated_newer_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    monkeypatch.setattr(
        runtime_repair,
        "verified_live_guard_daemon_identity",
        lambda _home: {
            "package_version": "3.0.35",
            "runtime_fingerprint": "newer",
            "compatibility_version": manager.GUARD_DAEMON_COMPATIBILITY_VERSION,
            "source_root": "Library/Application Support/org.hol.guard.desktop/core/versions/3.0.35/hol-guard",
        },
    )
    monkeypatch.setattr(
        runtime_repair,
        "_verified_live_runtime",
        lambda _state: (runtime_repair.Version("3.0.35"), "3.0.35", "newer"),
    )
    monkeypatch.setattr(
        runtime_repair,
        "repair_approval_center_locator",
        lambda _home: {"repaired": True, "cleared": []},
    )
    monkeypatch.setattr(runtime_repair, "__version__", "3.0.34")
    monkeypatch.setattr(
        runtime_repair,
        "retire_all_guard_daemons_for_home",
        lambda _home: (_ for _ in ()).throw(AssertionError("newer runtime must remain active")),
    )

    result = runtime_repair.repair_guard_daemon_runtime(guard_home)

    assert result["runtime_status"] == "retained_newer_runtime"
    assert result["daemon_version"] == "3.0.35"
    assert result["cursor_hook_rebind"] == "stable_frozen_cli_unavailable"


def test_repair_restarts_newer_mismatched_non_desktop_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setattr(
        runtime_repair,
        "verified_live_guard_daemon_identity",
        lambda _home: {
            "package_version": "3.0.35",
            "runtime_fingerprint": "foreign-runtime",
            "compatibility_version": manager.GUARD_DAEMON_COMPATIBILITY_VERSION,
            "source_root": "/opt/hol-guard/lib/python",
        },
    )
    monkeypatch.setattr(
        runtime_repair,
        "_verified_live_runtime",
        lambda _state: (runtime_repair.Version("3.0.35"), "3.0.35", "foreign-runtime"),
    )
    monkeypatch.setattr(runtime_repair, "__version__", "3.0.34")
    monkeypatch.setattr(
        runtime_repair,
        "repair_approval_center_locator",
        lambda _home: {"repaired": True, "cleared": []},
    )
    monkeypatch.setattr(runtime_repair, "retire_all_guard_daemons_for_home", lambda _home: [321])
    monkeypatch.setattr(runtime_repair, "guard_daemon_retirement_is_complete", lambda _home: True)
    monkeypatch.setattr(runtime_repair, "clear_guard_daemon_state", lambda _home: None)
    monkeypatch.setattr(
        runtime_repair,
        "ensure_guard_daemon_after_update",
        lambda _home, *, home_dir: "http://127.0.0.1:5474",
    )

    result = runtime_repair.repair_guard_daemon_runtime(guard_home, home_dir=home_dir)

    assert result["runtime_status"] == "restarted"
    assert result["daemon_version"] == "3.0.35"


def test_repair_validates_home_before_retiring_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing_home = tmp_path / "missing-home"
    monkeypatch.setattr(
        runtime_repair,
        "retire_all_guard_daemons_for_home",
        lambda _home: (_ for _ in ()).throw(AssertionError("invalid home must fail before retirement")),
    )

    with pytest.raises(FileNotFoundError):
        runtime_repair.repair_guard_daemon_runtime(tmp_path / "guard-home", home_dir=missing_home)


def test_repair_retains_equal_version_peer_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setattr(
        runtime_repair,
        "verified_live_guard_daemon_identity",
        lambda _home: {
            "package_version": "3.0.34",
            "runtime_fingerprint": "desktop-sidecar",
            "compatibility_version": manager.GUARD_DAEMON_COMPATIBILITY_VERSION,
        },
    )
    monkeypatch.setattr(runtime_repair, "__version__", "3.0.34")
    monkeypatch.setattr(
        runtime_repair,
        "repair_approval_center_locator",
        lambda _home: {"repaired": True, "cleared": []},
    )
    monkeypatch.setattr(
        runtime_repair,
        "retire_all_guard_daemons_for_home",
        lambda _home: (_ for _ in ()).throw(AssertionError("same-release peer runtime must remain active")),
    )

    result = runtime_repair.repair_guard_daemon_runtime(guard_home, home_dir=home_dir)

    assert result["runtime_status"] == "current"
    assert result["daemon_version"] == "3.0.34"
    assert result["cli_version"] == "3.0.34"
    assert result["cursor_hook_rebind"] == "stable_frozen_cli_unavailable"


def test_repair_restarts_older_desktop_core_sidecar(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    source_root = "Library/Application Support/org.hol.guard.desktop/core/versions/3.0.45/hol-guard"
    monkeypatch.setattr(
        runtime_repair,
        "verified_live_guard_daemon_identity",
        lambda _home: {
            "package_version": "3.0.45",
            "runtime_fingerprint": "desktop-sidecar",
            "source_root": source_root,
        },
    )
    monkeypatch.setattr(
        runtime_repair,
        "_verified_live_runtime",
        lambda _state: (runtime_repair.Version("3.0.45"), "3.0.45", "desktop-sidecar"),
    )
    monkeypatch.setattr(runtime_repair, "__version__", "3.0.46")
    monkeypatch.setattr(
        runtime_repair,
        "repair_approval_center_locator",
        lambda _home: {"repaired": True, "cleared": []},
    )
    monkeypatch.setattr(runtime_repair, "retire_all_guard_daemons_for_home", lambda _home: [321])
    monkeypatch.setattr(runtime_repair, "guard_daemon_retirement_is_complete", lambda _home: True)
    monkeypatch.setattr(runtime_repair, "clear_guard_daemon_state", lambda _home: None)
    monkeypatch.setattr(
        runtime_repair,
        "ensure_guard_daemon_after_update",
        lambda _home, *, home_dir: "http://127.0.0.1:5474",
    )

    result = runtime_repair.repair_guard_daemon_runtime(guard_home, home_dir=home_dir)

    assert result["runtime_status"] == "restarted"
    assert result["daemon_version"] == "3.0.45"
    assert result["cli_version"] == "3.0.46"


def test_repair_restarts_desktop_sidecar_with_invalid_package_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    source_root = "Library/Application Support/org.hol.guard.desktop/core/versions/3.0.45/hol-guard"
    monkeypatch.setattr(
        runtime_repair,
        "verified_live_guard_daemon_identity",
        lambda _home: {
            "package_version": "not-a-version",
            "runtime_fingerprint": "desktop-sidecar",
            "source_root": source_root,
        },
    )
    monkeypatch.setattr(runtime_repair, "__version__", "3.0.46")
    monkeypatch.setattr(
        runtime_repair,
        "repair_approval_center_locator",
        lambda _home: {"repaired": True, "cleared": []},
    )
    monkeypatch.setattr(runtime_repair, "retire_all_guard_daemons_for_home", lambda _home: [321])
    monkeypatch.setattr(runtime_repair, "guard_daemon_retirement_is_complete", lambda _home: True)
    monkeypatch.setattr(runtime_repair, "clear_guard_daemon_state", lambda _home: None)
    monkeypatch.setattr(
        runtime_repair,
        "ensure_guard_daemon_after_update",
        lambda _home, *, home_dir: "http://127.0.0.1:5474",
    )

    result = runtime_repair.repair_guard_daemon_runtime(guard_home, home_dir=home_dir)

    assert result["runtime_status"] == "restarted"
    assert result["daemon_version"] == "not-a-version"
    assert result["cli_version"] == "3.0.46"


def test_repair_recycles_missing_absolute_desktop_core_tree(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    missing = tmp_path / "org.hol.guard.desktop" / "core" / "versions" / "3.0.45" / "hol-guard"
    monkeypatch.setattr(
        runtime_repair,
        "verified_live_guard_daemon_identity",
        lambda _home: {
            "package_version": "3.0.45",
            "runtime_fingerprint": "desktop-sidecar",
            "source_root": str(missing),
        },
    )
    monkeypatch.setattr(runtime_repair, "__version__", "3.0.46")
    monkeypatch.setattr(
        runtime_repair,
        "repair_approval_center_locator",
        lambda _home: {"repaired": True, "cleared": []},
    )
    monkeypatch.setattr(runtime_repair, "retire_all_guard_daemons_for_home", lambda _home: [321])
    monkeypatch.setattr(runtime_repair, "guard_daemon_retirement_is_complete", lambda _home: True)
    monkeypatch.setattr(runtime_repair, "clear_guard_daemon_state", lambda _home: None)
    monkeypatch.setattr(
        runtime_repair,
        "ensure_guard_daemon_after_update",
        lambda _home, *, home_dir: "http://127.0.0.1:5474",
    )

    result = runtime_repair.repair_guard_daemon_runtime(guard_home, home_dir=home_dir)

    assert result["runtime_status"] == "restarted"
    assert result["daemon_version"] == "3.0.45"


def test_repair_restarts_when_authenticated_state_is_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setattr(runtime_repair, "verified_live_guard_daemon_identity", lambda _home: None)
    monkeypatch.setattr(runtime_repair, "__version__", "3.0.34")
    monkeypatch.setattr(
        runtime_repair,
        "repair_approval_center_locator",
        lambda _home: {"repaired": True, "cleared": []},
    )
    monkeypatch.setattr(runtime_repair, "retire_all_guard_daemons_for_home", lambda _home: [])
    monkeypatch.setattr(runtime_repair, "guard_daemon_retirement_is_complete", lambda _home: True)
    monkeypatch.setattr(runtime_repair, "clear_guard_daemon_state", lambda _home: None)
    monkeypatch.setattr(
        runtime_repair,
        "ensure_guard_daemon_after_update",
        lambda _home, *, home_dir: "http://127.0.0.1:5474",
    )

    result = runtime_repair.repair_guard_daemon_runtime(guard_home, home_dir=home_dir)

    assert result["runtime_status"] == "restarted"
    assert result["daemon_version"] == "unknown"


def test_repair_rejects_invalid_installed_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setattr(runtime_repair, "verified_live_guard_daemon_identity", lambda _home: None)
    monkeypatch.setattr(runtime_repair, "__version__", "invalid version")
    monkeypatch.setattr(
        runtime_repair,
        "repair_approval_center_locator",
        lambda _home: {"repaired": True, "cleared": []},
    )

    with pytest.raises(RuntimeError, match="package version is invalid"):
        runtime_repair.repair_guard_daemon_runtime(tmp_path / "guard-home", home_dir=home_dir)


def test_repair_rejects_home_file(
    tmp_path: Path,
) -> None:
    home_file = tmp_path / "home-file"
    home_file.write_text("not a directory", encoding="utf-8")

    with pytest.raises(RuntimeError, match="user home directory"):
        runtime_repair.repair_guard_daemon_runtime(tmp_path / "guard-home", home_dir=home_file)


@pytest.mark.parametrize(
    ("state", "expected"),
    [("stuck", "restarted"), ("ready", "current"), ("retrying", "current"), ("repairing", "current")],
)
def test_repair_restarts_a_current_daemon_that_refuses_every_hook(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    state: str,
    expected: str,
) -> None:
    guard_home = tmp_path / "guard-home"
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    retired: list[Path] = []

    @contextmanager
    def lifecycle_lock(_home: Path, *, deadline: float | None = None):
        yield

    monkeypatch.setattr(
        runtime_repair,
        "verified_live_guard_daemon_identity",
        lambda _home: {
            "package_version": "3.0.34",
            "runtime_fingerprint": "current",
            "compatibility_version": manager.GUARD_DAEMON_COMPATIBILITY_VERSION,
            "policy_publication": {"state": state},
        },
    )
    monkeypatch.setattr(runtime_repair, "__version__", "3.0.34")
    monkeypatch.setattr(runtime_repair, "_guard_daemon_start_lock", lifecycle_lock)
    monkeypatch.setattr(
        runtime_repair,
        "repair_approval_center_locator",
        lambda _home: {"repaired": True, "cleared": []},
    )
    monkeypatch.setattr(
        runtime_repair,
        "retire_all_guard_daemons_for_home",
        lambda home: retired.append(home) or [321],
    )
    monkeypatch.setattr(runtime_repair, "guard_daemon_retirement_is_complete", lambda _home: True)
    monkeypatch.setattr(runtime_repair, "clear_guard_daemon_state", lambda _home: None)
    monkeypatch.setattr(
        runtime_repair,
        "ensure_guard_daemon_after_update",
        lambda _home, *, home_dir: "http://127.0.0.1:5474",
    )

    result = runtime_repair.repair_guard_daemon_runtime(guard_home, home_dir=home_dir)

    assert result["runtime_status"] == expected
    assert retired == ([guard_home] if expected == "restarted" else [])
