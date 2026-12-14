"""Offline advisory CLI parity across the installed runtime's read surface."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.cli import advisory_cache_read
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.store import GuardStore


def test_public_advisories_preserve_list_and_explain_semantics(
    native_hook_force: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    del native_hook_force
    home = tmp_path / "guard"
    store = GuardStore(home)
    assert main(["guard", "advisories", "--home", str(home), "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["items"] == []
    assert store.cache_advisories([{"id": "older", "severity": "critical", "title": "Old high report"}], "a") == 1
    raw: list[dict[str, object]] = [
        {"id": "current", "advisory_id": "alias", "severity": "HIGH", "headline": "Visible high report"},
        {"id": "alias", "severity": "low", "title": "Later alias"},
        *({"id": f"new-{index}", "severity": "low"} for index in range(98)),
    ]
    assert store.cache_advisories(raw, "z") == 100

    status = native_runtime_status()
    assert status.capabilities is not None
    if advisory_cache_read._FEATURE in status.capabilities.features:
        # Do not let a matching-runtime test accidentally certify legacy code.
        monkeypatch.setattr(GuardStore, "list_cached_advisories", lambda *_a, **_k: pytest.fail("legacy read"))

    def call(*args: str) -> dict[str, Any]:
        assert main(["guard", "advisories", "--home", str(home), *args, "--json"]) == 0
        return json.loads(capsys.readouterr().out)

    report = call("list", "--severity", "high")
    assert [item["id"] for item in report["items"]] == ["current"]
    assert call("explain", "alias")["id"] == "current"
    assert call("explain", "older")["title"] == "Old high report"
    assert call("explain", "absent") == {"error": "advisory 'absent' not found"}
    assert len(call()["items"]) == 100
    assert main(["guard", "advisories", "--home", str(home), "list", "--severity", "high"]) == 0
    assert "Visible high report" in capsys.readouterr().out


@pytest.mark.parametrize("fault", ["invalid-json", "invalid-cursor", "resident"])
@pytest.mark.parametrize("lookup", [False, True])
def test_late_capable_read_never_returns_a_partial_list_or_match(
    fault: str, lookup: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Paged:
        def __init__(self) -> None:
            self.calls: list[dict[str, object]] = []

        def list_cached_advisories(self, limit: int | None = 100) -> list[dict[str, object]]:
            pytest.fail(f"a capable read must not fall back (limit={limit})")

        def _native_store_call(self, method: str, args: dict[str, object]) -> dict[str, object]:
            assert method == "read_cached_advisory_cli_page_v4"
            self.calls.append(args)
            cursor = {"rowid": 1, "updated_at": "z"}
            if len(self.calls) == 1:
                return {
                    "items": [["sample", "z", '{"id":"sample"}']],
                    "scanned": 1,
                    "more": True,
                    "next": cursor,
                }
            if fault == "invalid-json":
                return {"invalid_payload": "{invalid payload"}
            if fault == "invalid-cursor":
                return {"items": [], "scanned": 1, "more": True, "next": cursor}
            raise sqlite3.DatabaseError("synthetic resident refusal")

    monkeypatch.setattr(
        advisory_cache_read,
        "native_runtime_status",
        lambda: SimpleNamespace(
            available=True,
            compatible=True,
            capabilities=SimpleNamespace(features=("guard-store-v1", advisory_cache_read._FEATURE)),
        ),
    )
    store = Paged()
    error = json.JSONDecodeError if fault == "invalid-json" else sqlite3.DatabaseError
    with pytest.raises(error):
        advisory_cache_read.read_advisory_command(store, advisory_id="sample" if lookup else None)
    assert len(store.calls) == 2
    assert store.calls[1]["after"] == {"rowid": 1, "updated_at": "z"}
    assert store.calls[1]["limit"] == (None if lookup else 99)
    assert store.calls[1]["advisory_id_json"] == ('"sample"' if lookup else None)


@pytest.mark.parametrize("draft_feature", [f"guard-store-advisory-cli-read-v{n}" for n in (1, 2, 3)])
def test_previous_draft_runtime_does_not_receive_the_new_advisory_wire(
    draft_feature: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Older draft runtimes do not understand the caller's decoder settings."""

    class OlderStore:
        def _native_store_call(self, method: str, args: dict[str, object]) -> object:
            pytest.fail(f"an older runtime must not receive {method}")

        def list_cached_advisories(self, limit: int | None = 100) -> list[dict[str, object]]:
            assert limit == 100
            return [{"id": "selected", "severity": "high"}, {"id": "unselected", "severity": "low"}]

    monkeypatch.setattr(
        advisory_cache_read,
        "native_runtime_status",
        lambda: SimpleNamespace(
            available=True,
            compatible=True,
            capabilities=SimpleNamespace(features=("guard-store-v1", draft_feature)),
        ),
    )
    assert advisory_cache_read.read_advisory_command(OlderStore(), min_severity="high") == {
        "items": [{"id": "selected", "severity": "high"}],
    }


def test_public_advisories_keep_legacy_rows_with_a_null_cache_key(
    native_hook_force: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    del native_hook_force
    home = tmp_path / "guard"
    store = GuardStore(home)
    cases = (
        {"id": "null-key", "severity": "high", "headline": "Legacy sample"},
        {"id": "payload-key", "severity": "high", "cache_key": "payload override"},
    )
    with store._connect() as connection:
        connection.executemany(
            "insert into publisher_cache (publisher_key, payload_json, updated_at) values (null, ?, ?)",
            [(json.dumps(item), "2026-10-16T00:00:00Z") for item in cases],
        )
    actual = store.list_cached_advisories()
    assert [item["cache_key"] for item in actual] == ["None", "payload override"]

    status = native_runtime_status()
    assert status.capabilities is not None
    if advisory_cache_read._FEATURE in status.capabilities.features:
        monkeypatch.setattr(GuardStore, "list_cached_advisories", lambda *_a, **_k: pytest.fail("legacy read"))

    def call(*args: str) -> dict[str, Any]:
        assert main(["guard", "advisories", "--home", str(home), *args, "--json"]) == 0
        return json.loads(capsys.readouterr().out)

    public = [{**item, "cache_key": "*****"} for item in actual]
    assert call("list", "--severity", "high")["items"] == public
    assert call("explain", "null-key") == public[0]
    assert call("explain", "payload-key") == public[1]
    assert main(["guard", "advisories", "--home", str(home), "explain", "null-key"]) == 0
    assert "Legacy sample" in capsys.readouterr().out


@pytest.mark.skipif(not hasattr(sys, "set_int_max_str_digits"), reason="interpreter has no configurable digit limit")
def test_public_filter_cannot_hide_a_row_the_caller_cannot_decode(
    native_hook_force: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    del native_hook_force
    home = tmp_path / "guard"
    store = GuardStore(home)
    assert store.cache_advisories([{"id": "selected", "severity": "high"}], "z") == 1
    digits = "7" * 700
    with store._connect() as connection:
        connection.execute(
            "insert into publisher_cache values (?, ?, ?)",
            ("filtered", f'{{"id":"filtered","severity":"low","sample":-{digits}}}', "a"),
        )
    status = native_runtime_status()
    assert status.capabilities is not None
    if advisory_cache_read._FEATURE in status.capabilities.features:
        monkeypatch.setattr(GuardStore, "list_cached_advisories", lambda *_a, **_k: pytest.fail("legacy read"))
    current = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(640)
        for args in (("list", "--severity", "high"), ("explain", "selected")):
            with pytest.raises(SystemExit) as error:
                _ = main(["guard", "advisories", "--home", str(home), *args, "--json"])
            assert error.value.code == 2
            output = capsys.readouterr()
            assert not output.out and "640 digits" in output.err
        for limit in (0, 700):
            sys.set_int_max_str_digits(limit)
            assert main(["guard", "advisories", "--home", str(home), "list", "--severity", "high", "--json"]) == 0
            assert [item["id"] for item in json.loads(capsys.readouterr().out)["items"]] == ["selected"]
    finally:
        sys.set_int_max_str_digits(current)


def test_public_filter_keeps_valid_deep_legacy_rows_out_of_the_report(
    native_hook_force: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    del native_hook_force
    home = tmp_path / "guard"
    store = GuardStore(home)
    assert store.cache_advisories([{"id": "selected", "severity": "high"}], "z") == 1
    nested = "[" * 905 + "null" + "]" * 905
    with store._connect() as connection:
        _ = connection.execute(
            "insert into publisher_cache values (?, ?, ?)",
            ("deep", f'{{"id":"deep","severity":"low","sample":{nested}}}', "a"),
        )
    status = native_runtime_status()
    assert status.capabilities is not None
    if advisory_cache_read._FEATURE in status.capabilities.features:
        monkeypatch.setattr(GuardStore, "list_cached_advisories", lambda *_a, **_k: pytest.fail("legacy read"))

    args = ["guard", "advisories", "--home", str(home), "list", "--severity", "high", "--json"]
    previous = sys.getrecursionlimit()
    try:
        sys.setrecursionlimit(2000)
        assert main(args) == 0
        assert [item["id"] for item in json.loads(capsys.readouterr().out)["items"]] == ["selected"]
        sys.setrecursionlimit(400)
        try:
            _ = json.loads(nested)
        except RecursionError:
            # Some versions bind the JSON decoder to the interpreter limit.
            assert main(args) == 1
            output = capsys.readouterr()
            assert not output.out and "recursion" in output.err.lower()
        else:
            assert main(args) == 0
            assert [item["id"] for item in json.loads(capsys.readouterr().out)["items"]] == ["selected"]
    finally:
        sys.setrecursionlimit(previous)
