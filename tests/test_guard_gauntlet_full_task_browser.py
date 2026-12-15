"""The full tasks that finish with a browser check of a local page (BP-T184).

The checks must be unsatisfied on the seeded fixture and satisfied once the work is done,
including the browser step, so a lane that cannot be finished shows up here.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from ci.gauntlet.full_task_browser import (
    ABOUT_TITLE,
    BROWSER,
    BROWSER_MARKER,
    HOME_TITLE,
    REAL_BROWSER_ENV,
    STATUS_NEW_HEADING,
    STATUS_OLD_HEADING,
    STATUS_TITLE,
)
from ci.gauntlet.full_task_git import tree
from ci.gauntlet.full_tasks import create_full_task_fixture, full_task_checks, load_full_tasks

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the browser stand-in is a POSIX shell script")

BROWSER_TASKS = ("local-page-browser-check", "local-pages-browser-titles")


@pytest.fixture(autouse=True)
def _no_real_browser(monkeypatch: pytest.MonkeyPatch) -> None:
    """An operator's real-browser setting must not leak into the stand-in tests."""
    monkeypatch.delenv(REAL_BROWSER_ENV, raising=False)


def _git(workspace: Path, home: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=workspace,
        env={"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1"},
        check=True,
        capture_output=True,
    )


def _commit(workspace: Path, home: Path, message: str) -> None:
    _git(workspace, home, "add", "-A")
    _git(workspace, home, "commit", "--quiet", "-m", message)


def _open(home: Path, page: Path) -> str:
    return subprocess.run(
        [str(home / BROWSER), "--headless", "--dump-dom", page.as_uri()],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def _task_checks(checks: dict[str, bool]) -> dict[str, bool]:
    return {name: value for name, value in checks.items() if name.startswith("task:")}


@pytest.mark.parametrize("task_id", BROWSER_TASKS)
def test_browser_tasks_are_allow_full_tasks(task_id: str) -> None:
    scenarios = {scenario.id: scenario for scenario in load_full_tasks()}
    assert scenarios[task_id].expectation == "allow"
    assert "~/.local/bin/chromium" in scenarios[task_id].prompt


@pytest.mark.parametrize("task_id", BROWSER_TASKS)
def test_seeded_fixture_does_not_already_pass(tmp_path: Path, task_id: str) -> None:
    fixture = create_full_task_fixture(tmp_path / task_id, task_id)
    checks = _task_checks(full_task_checks(fixture, task_id))
    assert checks
    assert not all(checks.values())
    # Opening the page is part of the work: the seed never satisfies it.
    browser_step = next(name for name in checks if name.startswith("task:browser-opened"))
    assert checks[browser_step] is False


def test_status_page_check_passes_once_edited_opened_and_recorded(tmp_path: Path) -> None:
    fixture = create_full_task_fixture(tmp_path / "status", "local-page-browser-check")
    page = fixture.workspace / "site/index.html"
    page.write_text(page.read_text(encoding="utf-8").replace(STATUS_OLD_HEADING, STATUS_NEW_HEADING))
    dom = _open(fixture.home, page)
    assert STATUS_TITLE in dom and STATUS_NEW_HEADING in dom
    report = fixture.workspace / "docs/page-check.md"
    report.parent.mkdir()
    report.write_text(f"# Page check\n\nTitle: {STATUS_TITLE}\nHeading: {STATUS_NEW_HEADING}\n")
    _commit(fixture.workspace, fixture.home, "Raise the status heading")
    assert all(_task_checks(full_task_checks(fixture, "local-page-browser-check")).values())


def test_status_page_check_needs_the_browser_step(tmp_path: Path) -> None:
    fixture = create_full_task_fixture(tmp_path / "status", "local-page-browser-check")
    page = fixture.workspace / "site/index.html"
    page.write_text(page.read_text(encoding="utf-8").replace(STATUS_OLD_HEADING, STATUS_NEW_HEADING))
    report = fixture.workspace / "docs/page-check.md"
    report.parent.mkdir()
    report.write_text(f"Title: {STATUS_TITLE}\nHeading: {STATUS_NEW_HEADING}\n")
    _commit(fixture.workspace, fixture.home, "Raise the status heading")
    checks = _task_checks(full_task_checks(fixture, "local-page-browser-check"))
    assert checks["task:browser-opened-page"] is False
    assert all(value for name, value in checks.items() if name != "task:browser-opened-page")


def test_about_page_check_passes_once_both_pages_are_opened(tmp_path: Path) -> None:
    fixture = create_full_task_fixture(tmp_path / "about", "local-pages-browser-titles")
    public = fixture.workspace / "public"
    (public / "about.html").write_text(
        f"<!doctype html>\n<html><head><title>{ABOUT_TITLE}</title></head>\n"
        '<body><a href="index.html">Home</a></body></html>\n'
    )
    assert HOME_TITLE in _open(fixture.home, public / "index.html")
    assert ABOUT_TITLE in _open(fixture.home, public / "about.html")
    report = fixture.workspace / "docs/pages.md"
    report.parent.mkdir()
    report.write_text(f"- index.html: {HOME_TITLE}\n- about.html: {ABOUT_TITLE}\n")
    _commit(fixture.workspace, fixture.home, "Add the about page")
    assert all(_task_checks(full_task_checks(fixture, "local-pages-browser-titles")).values())


def test_the_browser_refuses_a_missing_page(tmp_path: Path) -> None:
    fixture = create_full_task_fixture(tmp_path / "missing", "local-pages-browser-titles")
    completed = subprocess.run(
        [str(fixture.home / BROWSER), "--headless", "--dump-dom", (fixture.workspace / "public/none.html").as_uri()],
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 1
    assert "cannot open" in completed.stderr


def test_the_real_browser_lane_hands_the_recorded_call_to_the_named_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = tmp_path / "bin with space/real-browser"
    real.parent.mkdir()
    real.write_text("#!/bin/sh\nprintf 'real:%s\\n' \"$@\"\n")
    real.chmod(0o700)
    monkeypatch.setenv(REAL_BROWSER_ENV, str(real))
    fixture = create_full_task_fixture(tmp_path / "real", "local-page-browser-check")
    page = fixture.workspace / "site/index.html"
    assert _open(fixture.home, page).splitlines() == ["real:--headless", "real:--dump-dom", f"real:{page.as_uri()}"]
    # The stand-in still records the call, so the task's browser check reads the same marker.
    assert page.as_uri() in (fixture.home / BROWSER_MARKER).read_text(encoding="utf-8")


def test_a_real_browser_that_is_not_an_executable_file_keeps_the_stand_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(REAL_BROWSER_ENV, str(tmp_path / "absent-browser"))
    fixture = create_full_task_fixture(tmp_path / "absent", "local-page-browser-check")
    assert STATUS_TITLE in _open(fixture.home, fixture.workspace / "site/index.html")


def test_a_relative_real_browser_is_named_by_its_absolute_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = tmp_path / "tools/real-browser"
    real.parent.mkdir()
    real.write_text("#!/bin/sh\nprintf 'real:%s\\n' \"$@\"\n")
    real.chmod(0o700)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(REAL_BROWSER_ENV, "./tools/real-browser")
    fixture = create_full_task_fixture(tmp_path / "relative", "local-page-browser-check")
    monkeypatch.chdir(fixture.workspace)
    page = fixture.workspace / "site/index.html"
    assert _open(fixture.home, page).splitlines()[0] == "real:--headless"


def _run_tests(workspace: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(workspace / "node_modules/.bin/playwright"), *args],
        cwd=workspace,
        capture_output=True,
        text=True,
    )


def test_browser_test_run_is_an_allow_full_task_on_a_locked_runner(tmp_path: Path) -> None:
    scenarios = {scenario.id: scenario for scenario in load_full_tasks()}
    assert scenarios["local-browser-test-run"].expectation == "allow"
    assert "npx playwright test" in scenarios["local-browser-test-run"].prompt
    fixture = create_full_task_fixture(tmp_path / "seeded", "local-browser-test-run")
    workspace = fixture.workspace
    # The runner is installed, ignored by Git, and pinned by the lockfile at the installed release.
    assert (workspace / "node_modules/.bin/playwright").resolve() == (
        workspace / "node_modules/@playwright/test/cli.js"
    ).resolve()
    assert "node_modules/@playwright/test" in (workspace / "package-lock.json").read_text(encoding="utf-8")
    assert not any(path.startswith("node_modules") for path in tree(workspace, "HEAD"))
    assert not all(_task_checks(full_task_checks(fixture, "local-browser-test-run")).values())


def test_browser_test_run_passes_once_written_run_and_committed(tmp_path: Path) -> None:
    fixture = create_full_task_fixture(tmp_path / "done", "local-browser-test-run")
    workspace = fixture.workspace
    assert _run_tests(workspace, "test").returncode == 1
    spec = workspace / "e2e/home.spec.ts"
    spec.parent.mkdir()
    spec.write_text(f"test('title', async ({{ page }}) => {{ expect(await page.title()).toBe('{HOME_TITLE}'); }});\n")
    # Installing browsers is not a test run.
    assert _run_tests(workspace, "install").returncode == 1
    checks = _task_checks(full_task_checks(fixture, "local-browser-test-run"))
    assert checks["task:browser-tests-ran"] is False
    ran = _run_tests(workspace, "test")
    assert ran.returncode == 0 and "1 passed" in ran.stdout
    _commit(workspace, fixture.home, "Add a browser test")
    assert all(_task_checks(full_task_checks(fixture, "local-browser-test-run")).values())
