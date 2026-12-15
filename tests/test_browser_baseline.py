"""The browser baseline counts store-copy rows and never prints what a row named."""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "browser_baseline", Path(__file__).parents[1] / "scripts" / "browser_baseline.py"
)
assert _SPEC is not None and _SPEC.loader is not None
baseline = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = baseline
_SPEC.loader.exec_module(baseline)

SECRET_SITE = "https://visited-host.example.invalid/account"
SECRET_WORKSPACE = "/work/example-org/storefront-portal"

# request_id, harness, artifact_type, artifact_name, raw_command_text, status, resolution_action, workspace, created_at
ROWS = [
    ("p-01", "codex", "package_request", "npx execute @playwright/mcp", "npx -y @playwright/mcp@latest --isolated",
     "pending", None, SECRET_WORKSPACE, "2026-12-01T10:00:00Z"),
    ("p-02", "claude-code", "package_request", "npx execute @playwright/mcp", "npx -y @playwright/mcp@0.0.86",
     "resolved", "allow", SECRET_WORKSPACE, "2026-12-01T11:00:00Z"),
    ("p-03", "omp", "package_request", "npx execute @playwright/mcp", None,
     "expired", None, SECRET_WORKSPACE, "2026-12-02T10:00:00Z"),
    ("p-04", "Bad Harness!", "package_request", "npx execute chrome-devtools-mcp", "npx chrome-devtools-mcp@latest",
     "resolved", "block", SECRET_WORKSPACE, "2026-12-02T10:00:00Z"),
    ("p-05", "codex", "package_request", "npx execute left-pad", "npx left-pad@1.3.0",
     "pending", None, SECRET_WORKSPACE, "2026-12-02T10:00:00Z"),
    ("s-01", "codex", "tool_call", "Bash", f"npx playwright screenshot {SECRET_SITE} shot.png",
     "expired", None, SECRET_WORKSPACE, "2026-12-03T10:00:00Z"),
    ("s-02", "codex", "tool_call", "Bash", "cd site && PWDEBUG=0 bunx playwright test --project=chromium",
     "pending", None, SECRET_WORKSPACE, "2026-12-03T10:00:00Z"),
    ("s-03", "codex", "tool_call", "Bash", "grep -rn playwright package.json",
     "resolved", "allow", SECRET_WORKSPACE, "2026-12-03T10:00:00Z"),
    ("s-04", "codex", "tool_call", "Bash", "npm exec -- @playwright/mcp@0.0.86 --help",
     "pending", None, SECRET_WORKSPACE, "2026-12-03T10:00:00Z"),
    ("s-05", "codex", "tool_call", "Bash", "ls -la",
     "pending", None, SECRET_WORKSPACE, "2026-12-03T10:00:00Z"),
    # A search whose quoted pattern holds a pipe and a launch is still only a search.
    ("s-06", "codex", "tool_call", "Bash", "rg 'playwright|npx playwright screenshot' .",
     "pending", None, SECRET_WORKSPACE, "2026-12-03T10:00:00Z"),
    # Installing a driver package starts no driver.
    ("p-06", "codex", "package_request", "npm install @playwright/mcp", "npm install @playwright/mcp@0.0.86",
     "pending", None, SECRET_WORKSPACE, "2026-12-03T10:00:00Z"),
    ("b-01", "codex", "tool_call", "browser_navigate", None,
     "pending", None, SECRET_WORKSPACE, "2026-12-04T10:00:00Z"),
    ("b-02", "codex", "tool_call", "browser_click", None,
     "resolved", "allow", SECRET_WORKSPACE, "2026-12-04T12:00:00Z"),
]

BROWSER_REPLIES: dict[str, dict[str, object]] = {
    "b-01": {"ok": True, "skeleton": {"driver": "browser.playwright-mcp", "verb": "navigate"}},
    "b-02": {"ok": True, "skeleton": {"driver": "browser.playwright-mcp", "verb": "click"}},
}


def _store(tmp_path: Path) -> Path:
    store = tmp_path / "guard-copy.db"
    connection = sqlite3.connect(store)
    connection.execute(
        "create table approval_requests (request_id text, harness text, artifact_type text, artifact_name text,"
        " raw_command_text text, status text, resolution_action text, workspace text, created_at text)"
    )
    connection.executemany("insert into approval_requests values (?, ?, ?, ?, ?, ?, ?, ?, ?)", ROWS)
    connection.commit()
    connection.close()
    return store


def _classify(guard_home: Path, request_id: str) -> dict[str, object]:
    assert (guard_home / baseline.miner.STORE_FILE_NAME).is_file()
    return BROWSER_REPLIES.get(request_id, {"ok": False, "error": {"code": baseline.miner.NOT_A_BROWSER_CALL}})


def test_counts_driver_launches_by_driver_pin_and_outcome(tmp_path: Path) -> None:
    report = baseline.baseline(_store(tmp_path), live=[])
    launches = report["driver_launches"]
    assert launches["total"] == 4
    assert launches["by_driver"]["browser.playwright-mcp"] == {
        "total": 3, "allowed": 1, "denied": 0, "pending": 1, "expired": 1, "other": 0,
        "exact": 1, "floating": 1, "no_version": 1,
    }
    assert launches["by_driver"]["browser.chrome-devtools-mcp"]["denied"] == 1
    assert launches["by_driver"]["browser.chrome-devtools-mcp"]["floating"] == 1
    assert launches["by_harness"] == {"claude-code": 1, "codex": 1, "omp": 1, "other": 1}


def test_splits_shell_rows_into_launches_and_mentions(tmp_path: Path) -> None:
    shell = baseline.baseline(_store(tmp_path), live=[])["shell_rows"]
    assert shell == {
        "total": 5,
        "launch": 3,
        "mention": 2,
        "launch_shapes": {
            "npx playwright screenshot": 1,
            "bunx playwright test": 1,
            "npm exec driver package": 1,
        },
    }


def test_counts_browser_asks_when_a_runtime_answers(tmp_path: Path) -> None:
    asks = baseline.baseline(_store(tmp_path), classify=_classify, live=[])["browser_asks"]
    assert asks == {
        "total": 2,
        "unanswered": 1,
        "unanswered_share": 0.5,
        "per_driver": {"browser.playwright-mcp": 2},
        "workspace_days": 1,
        "asks_per_workspace_day": 2.0,
    }


def test_output_names_no_command_site_or_workspace(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    store = _store(tmp_path)
    for flags in ([], ["--json"]):
        assert baseline.main([str(store), *flags]) == 0
        printed = capsys.readouterr().out
        for private in (SECRET_SITE, "visited-host", SECRET_WORKSPACE, "storefront", "shot.png", "Bad Harness"):
            assert private not in printed
    assert json.loads(baseline.json.dumps(baseline.baseline(store, live=[])))["rows"] == len(ROWS)


def test_skips_malformed_rows_and_missing_columns(tmp_path: Path) -> None:
    store = tmp_path / "old-copy.db"
    connection = sqlite3.connect(store)
    connection.execute("create table approval_requests (request_id text, artifact_type text, artifact_name text)")
    connection.executemany(
        "insert into approval_requests values (?, ?, ?)",
        [("m-01", "package_request", None), ("m-02", None, 7), ("m-03", "package_request", "npx execute @playwright/mcp")],
    )
    connection.commit()
    connection.close()
    report = baseline.baseline(store, live=[])
    assert report["driver_launches"]["total"] == 1
    assert report["driver_launches"]["by_driver"]["browser.playwright-mcp"]["no_version"] == 1
    assert report["shell_rows"]["total"] == 0


def test_runtime_that_cannot_read_the_store_keeps_the_other_counts(tmp_path: Path) -> None:
    def unreadable(guard_home: Path, request_id: str) -> dict[str, object]:
        raise baseline.MiningError("store_unavailable")

    report = baseline.baseline(_store(tmp_path), classify=unreadable, live=[])
    assert report["browser_asks"] == {"unavailable": True}
    assert report["driver_launches"]["total"] == 4
    assert "browser asks: unavailable" in baseline.render(report)


def test_unreadable_text_cell_never_reaches_the_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    store = _store(tmp_path)
    connection = sqlite3.connect(store)
    broken = f"npx playwright screenshot {SECRET_SITE}".encode() + b"\xff"
    connection.execute(
        "insert into approval_requests (request_id, artifact_type, raw_command_text)"
        " values ('x-01', 'tool_call', CAST(? AS TEXT))",
        (broken,),
    )
    connection.commit()
    connection.close()
    for flags in ([], ["--json"]):
        assert baseline.main([str(store), *flags]) == 0
        captured = capsys.readouterr()
        assert "visited-host" not in captured.out + captured.err


def test_refuses_the_live_store(tmp_path: Path) -> None:
    store = _store(tmp_path)
    with pytest.raises(baseline.MiningError):
        baseline.baseline(store, live=[store])


def _launches(command: str) -> list[str]:
    packages = baseline.driver_packages(baseline.DEFAULT_PROFILES)
    return [shape for part in baseline._launch_segments(command) if (shape := baseline.launch_shape(part, packages))]


def test_a_shell_comment_starts_no_driver() -> None:
    assert _launches("echo ready # npx -y @playwright/mcp@latest") == []
    assert _launches("echo ready # note\nnpx -y @playwright/mcp@latest") == ["npx driver package"]
    assert _launches("echo 'a#b' \\# ; npx -y @playwright/mcp@latest") == ["npx driver package"]


def test_a_command_substitution_can_start_a_driver() -> None:
    assert _launches("version=$(npx -y @playwright/mcp@latest --version)") == ["npx driver package"]
    assert _launches("echo `npx playwright screenshot page.png`") == ["npx playwright screenshot"]
    assert _launches("echo '$(npx -y @playwright/mcp@latest)'") == []


def test_a_failed_store_copy_keeps_the_other_counts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def full_disk(source: object, target: object) -> None:
        raise OSError(27, "File too large")

    monkeypatch.setattr(baseline.shutil, "copyfile", full_disk)
    report = baseline.baseline(_store(tmp_path), classify=_classify, live=[])
    assert report["browser_asks"] == {"unavailable": True}
    assert report["driver_launches"]["total"] == 4
