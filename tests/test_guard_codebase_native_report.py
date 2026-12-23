"""Public Codebases listing, native routing, and all-or-nothing collection."""

from __future__ import annotations

import io
import json
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner.cli import _build_parser, main
from codex_plugin_scanner.guard import codebase_report_legacy, native_codebase_report
from codex_plugin_scanner.guard import workspace_assessment_worker as worker
from codex_plugin_scanner.guard.cli.codebase_commands import run_codebases_command
from codex_plugin_scanner.guard.config import GuardConfig
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.native_runtime_values import NativeRuntimeCapabilities, NativeRuntimeStatus
from codex_plugin_scanner.guard.store import GuardStore

from .test_guard_codebases_cli import STAT, run, snapshots


def test_verified_older_capabilities_use_the_legacy_store_reads_in_both_formats(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # This only controls capability discovery and the raw store replies. The
    # public command and compatibility rendering run without replacement.
    status = NativeRuntimeStatus(
        mode="auto",
        available=True,
        compatible=True,
        reason="verified fixture",
        capabilities=NativeRuntimeCapabilities(1, "3.62.0", "0" * 64, "a" * 40, "fixture", ("guard-store-v1",)),
    )
    monkeypatch.setattr(native_codebase_report, "native_runtime_status", lambda: status)
    assert native_codebase_report.needs_older_report()
    store = GuardStore(tmp_path / "guard-home")
    calls: list[tuple[str, dict[str, object]]] = []

    def raw_reads(method: str, args: Mapping[str, object]) -> object:
        calls.append((method, dict(args)))
        if method == "list_workspace_assessment_runs":
            return {"items": [], "next": None}
        assert method == "list_workspace_assessment_worktrees"
        return {
            "items": [
                {
                    "root": "/example/project",
                    "codebase_key": "a" * 64,
                    "worktree_key": "b" * 64,
                    "dirty_generation": 0,
                    "last_completed_generation": 0,
                    "last_scan_at_ms": None,
                    "paused": 0,
                    "admitted_at_ms": 1,
                    "ended": 0,
                }
            ],
            "next": None,
        }

    monkeypatch.setattr(store, "_native_store_call", raw_reads)
    text_code, text = run(store, ["list"])
    json_code, encoded = run(store, ["list", "--json"])
    assert text_code == json_code == 0
    assert text == "Codebases Guard checks on this machine:\n  /example/project  (waiting to check)\n"
    assert json.loads(encoded)["codebases"][0]["check_state"] == "waiting to check"
    assert (
        calls
        == [
            ("list_workspace_assessment_runs", {"mode": "latest"}),
            ("list_workspace_assessment_worktrees", {"include_paused": True}),
        ]
        * 2
    )


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_public_codebases_list_routes_both_formats_to_native_without_changing_rows(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "guard-home"
    repo = tmp_path / "example-repo"
    repo.mkdir()
    snapshots(monkeypatch, worker, STAT)
    store = GuardStore(home)
    assert run(store, ["add", str(repo)])[0] == 0
    config = GuardConfig(guard_home=home, workspace=None, workspace_assessment_enabled=False)
    before, older_text = codebase_report_legacy.build_older_report(store, None)
    status = native_runtime_status()
    assert status.capabilities is not None and "codebase-check-report-v1" in status.capabilities.features

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("a capable native runtime must own the whole listing")

    monkeypatch.setattr(codebase_report_legacy, "build_older_report", no_legacy)
    actual_call = GuardStore._native_store_call
    seen: list[tuple[str, dict[str, object]]] = []

    def record(
        owner: GuardStore,
        method: str,
        args: Mapping[str, object],
        *,
        busy_timeout_seconds: float | None = None,
    ) -> object:
        if "report_format" in args:
            seen.append((method, dict(args)))
        return cast(object, actual_call(owner, method, args, busy_timeout_seconds=busy_timeout_seconds))

    monkeypatch.setattr(GuardStore, "_native_store_call", record)
    cli = ["guard", "codebases", "list", "--guard-home", str(home)]
    assert main([*cli, "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == before
    assert main(cli) == 0
    assert capsys.readouterr().out == older_text + "\n"
    _, warning_json = run(store, ["list", "--json"], config=config)
    values = cast(dict[str, object], json.loads(warning_json))
    assert values["codebases"] == before["codebases"]
    warning = values["warning"]
    assert isinstance(warning, str) and warning.startswith("Background checks are turned off")
    _, warning_text = run(store, ["list"], config=config)
    assert warning_text == f"{older_text}\n{values['warning']}\n"
    assert seen == [
        ("read_workspace_assessment_codebase_report", {"report_format": "json", "checks_disabled": False}),
        ("read_workspace_assessment_codebase_report", {"report_format": "text", "checks_disabled": False}),
        ("read_workspace_assessment_codebase_report", {"report_format": "json", "checks_disabled": True}),
        ("read_workspace_assessment_codebase_report", {"report_format": "text", "checks_disabled": True}),
    ]


@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("refused", [False, True])
def test_invalid_or_unavailable_later_page_prints_no_partial_listing(
    monkeypatch: pytest.MonkeyPatch, as_json: bool, refused: bool, tmp_path: Path
) -> None:
    store = GuardStore(tmp_path / "guard-home")
    cursor = [1, "example-worktree", "example-codebase", 3, 4]
    row = {
        "root": "/example/first",
        "codebase_key": cursor[2],
        "worktree_key": cursor[1],
        "admitted_at_ms": cursor[0],
        "dirty_generation": 0,
        "last_completed_generation": 0,
        "stale": False,
        "last_scan_at_ms": None,
        "paused": False,
        "ended": False,
        "check_state": "waiting to check",
    }
    first: dict[str, object] = (
        {"items": [row], "next": cursor, "warning": None}
        if as_json
        else {"text": "Example heading\n  /example/first\n", "next": cursor}
    )
    calls: list[dict[str, object]] = []

    def page(method: str, args: Mapping[str, object]) -> dict[str, object]:
        assert method == "read_workspace_assessment_codebase_report"
        calls.append(dict(args))
        if len(calls) == 1:
            return first
        assert args["after"] == cursor
        if refused:
            raise NativeGuardStoreUnavailable("example native report refused")
        return {**first, "next": [1, *cursor[1:]]}

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("a current runtime's page error must never retry through the older report")

    monkeypatch.setattr(native_codebase_report, "needs_older_report", lambda: False)
    monkeypatch.setattr(codebase_report_legacy, "build_older_report", no_legacy)
    monkeypatch.setattr(store, "_native_store_call", page)
    parser = _build_parser("hol-guard", program_mode="combined")
    args = parser.parse_args(["guard", "codebases", "list", *(["--json"] if as_json else [])])
    output = io.StringIO()
    with pytest.raises(NativeGuardStoreUnavailable if refused else RuntimeError):
        _ = run_codebases_command(args, store=store, output_stream=output)
    assert len(calls) == 2
    assert output.getvalue() == ""


@pytest.mark.parametrize("as_json", [False, True])
def test_raw_worktree_reply_never_negotiates_legacy(monkeypatch: pytest.MonkeyPatch, as_json: bool) -> None:
    class RawStore:
        def _native_store_call(self, method: str, args: Mapping[str, object]) -> object:
            assert method == "read_workspace_assessment_codebase_report"
            assert "after" not in args
            return {"items": [], "next": None}

    monkeypatch.setattr(native_codebase_report, "needs_older_report", lambda: False)
    with pytest.raises(RuntimeError, match="native Codebases report returned no answer"):
        _ = native_codebase_report.build_native_report(RawStore(), as_json=as_json, checks_disabled=False)


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_actual_store_pages_keep_admission_order_and_print_warning_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    home = tmp_path / "guard-home"
    store = GuardStore(home)
    config = GuardConfig(guard_home=home, workspace=None, workspace_assessment_enabled=False)
    rows = [("a" * 64, f"{index:064x}", f"/example/codebase-{index:04}", index, index % 2) for index in range(515)]
    with store._connect() as connection:
        _ = connection.executemany(
            """
            insert into workspace_assessment_state
            (codebase_key, worktree_key, private_root, admitted_at_ms, paused)
            values (?, ?, ?, ?, ?)
            """,
            rows[::-1],
        )
    scope = native_runtime_status()
    assert scope.capabilities is not None and "codebase-check-report-v1" in scope.capabilities.features

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("older two-read implementation cannot serve the current Codebases report")

    monkeypatch.setattr(codebase_report_legacy, "build_older_report", no_legacy)
    actual_call = GuardStore._native_store_call
    pages: list[tuple[str, bool]] = []

    def paged_call(
        owner: GuardStore,
        method: str,
        args: Mapping[str, object],
        *,
        busy_timeout_seconds: float | None = None,
    ) -> object:
        if isinstance(format_name := args.get("report_format"), str):
            pages.append((format_name, "after" in args))
        return cast(object, actual_call(owner, method, args, busy_timeout_seconds=busy_timeout_seconds))

    monkeypatch.setattr(GuardStore, "_native_store_call", paged_call)
    _, output = run(store, ["list", "--json"], config=config)
    payload = cast(dict[str, object], json.loads(output))
    listed = cast(list[dict[str, object]], payload["codebases"])
    assert [item["root"] for item in listed] == [row[2] for row in rows]
    for index, record in enumerate(listed):
        assert record["check_state"] == ("paused" if index % 2 else "waiting to check")
    _, terminal = run(store, ["list"], config=config)
    warning = payload["warning"]
    assert isinstance(warning, str)
    assert terminal.count(warning) == 1 and terminal.endswith(warning + "\n")
    assert terminal.count("Codebases Guard checks on this machine:") == 1
    assert terminal.splitlines()[1:-1] == [f"  {item['root']}  ({item['check_state']})" for item in listed]
    assert pages == [("json", False), ("json", True), ("text", False), ("text", True)]
    with store._connect() as connection:
        assert connection.execute("select count(*) from workspace_assessment_runs").fetchone()[0] == 0
