"""Windows per-user folders the Gauntlet gives its fixture homes. No live inference."""

from __future__ import annotations

from pathlib import Path

from ci.gauntlet.host_process import windows_profile_folders


def test_temp_and_app_data_live_in_the_fixture_home(tmp_path: Path) -> None:
    # A Windows daemon left with the lane's TEMP classifies Git Bash /tmp
    # against the runner's temp folder, not the user's, and reviews ordinary
    # scratch cleanup. Both the agent and the daemon take these folders.
    home = tmp_path / "home"
    folders = windows_profile_folders(home)
    temporary = home / "AppData" / "Local" / "Temp"
    assert folders == {
        "APPDATA": str(home / "AppData" / "Roaming"),
        "LOCALAPPDATA": str(home / "AppData" / "Local"),
        "TEMP": str(temporary),
        "TMP": str(temporary),
        "TMPDIR": str(temporary),
    }
    assert temporary.is_dir()
    assert (home / "AppData" / "Roaming").is_dir()


def test_the_lane_daemon_takes_the_fixture_profile_on_windows() -> None:
    source = (Path(__file__).resolve().parents[1] / "ci" / "native_daemon_harness.py").read_text(encoding="utf-8")
    assert "windows_profile_folders(Path(home))" in source
