"""The browser prompt miner groups store-copy rows and never prints what the call named."""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "mine_browser_prompts", Path(__file__).parents[1] / "scripts" / "mine_browser_prompts.py"
)
assert _SPEC is not None and _SPEC.loader is not None
miner = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = miner
_SPEC.loader.exec_module(miner)

ROWS = [
    ("r-01", "resolved", "allow"),
    ("r-02", "resolved", "allow"),
    ("r-03", "resolved", "allow"),
    ("r-04", "resolved", "block"),
    ("r-05", "pending", None),
    ("r-06", "resolved", "allow"),
]


def _skeleton(verb: str | None, reasons: list[str], *, unclassified: str | None = None) -> dict[str, object]:
    skeleton: dict[str, object] = {
        "driver": "playwright-mcp",
        "tool": "browser_navigate",
        "reason_codes": reasons,
        "origin": {"placeholder": "https://site-a.example.test/", "loopback": False},
        "arguments": {"url": "https://visited-host.example.invalid/orders?page=7"},
    }
    if unclassified is not None:
        skeleton["unclassified"] = unclassified
    else:
        skeleton["verb"] = verb
    return skeleton


REPLIES: dict[str, dict[str, object]] = {
    "r-01": {"ok": True, "skeleton": _skeleton("navigate", ["browser_navigate_unlisted_site"])},
    "r-02": {"ok": True, "skeleton": _skeleton("navigate", ["browser_navigate_unlisted_site"])},
    "r-03": {"ok": True, "skeleton": _skeleton("submit", ["browser_submit_unlisted_site"])},
    "r-04": {"ok": True, "skeleton": _skeleton("submit", ["browser_submit_unlisted_site"])},
    "r-05": {"ok": True, "skeleton": _skeleton(None, ["browser_unknown_tool"], unclassified="tool_not_listed")},
    "r-06": {"ok": False, "error": {"code": "not_a_browser_call", "message": "Not a browser call."}},
}


def _store(tmp_path: Path) -> Path:
    store = tmp_path / "copy.db"
    connection = sqlite3.connect(store)
    connection.execute(
        "create table approval_requests (request_id text primary key, harness text, status text, "
        "resolution_action text, raw_command_text text)"
    )
    connection.executemany(
        "insert into approval_requests values (?, 'codex', ?, ?, 'open https://visited-host.example.invalid')",
        ROWS,
    )
    connection.commit()
    connection.close()
    return store


def _classify(seen: list[Path]):
    def classify(guard_home: Path, request_id: str) -> dict[str, object] | None:
        seen.append(guard_home)
        assert (guard_home / "guard.db").is_file()
        return REPLIES[request_id]

    return classify


def test_groups_by_driver_verb_and_reasons_and_flags_always_allowed_classes(tmp_path: Path) -> None:
    store = _store(tmp_path)
    seen: list[Path] = []
    classes = miner.mine(store, _classify(seen), live=[])

    by_verb = {item.verb: item for item in classes}
    assert set(by_verb) == {"navigate", "submit", "unclassified:tool_not_listed"}
    navigate = by_verb["navigate"]
    assert (navigate.rows, navigate.allowed, navigate.candidate) == (2, 2, True)
    submit = by_verb["submit"]
    assert (submit.rows, submit.allowed, submit.denied, submit.candidate) == (2, 1, 1, False)
    unknown = by_verb["unclassified:tool_not_listed"]
    assert (unknown.pending, unknown.candidate) == (1, False)
    assert classes[0] is navigate
    assert seen and all(home != store.parent for home in seen)
    assert not seen[0].exists()


def test_output_carries_no_address_argument_or_command_text(tmp_path: Path) -> None:
    classes = miner.mine(_store(tmp_path), _classify([]), live=[])
    text = miner.render(classes) + json.dumps([item.as_dict() for item in classes])
    for leaked in ("visited-host", "site-a", "page=7","https://", "example"):
        assert leaked not in text


def test_reply_values_that_are_not_plain_codes_are_redacted(tmp_path: Path) -> None:
    def classify(guard_home: Path, request_id: str) -> dict[str, object] | None:
        skeleton = _skeleton("navigate", ["https://visited-host.example.invalid/"])
        skeleton["driver"] = "Driver With Spaces /x"
        return {"ok": True, "skeleton": skeleton}

    classes = miner.mine(_store(tmp_path), classify, live=[])
    text = miner.render(classes)
    assert "visited-host" not in text and "Driver With Spaces" not in text
    assert classes[0].driver == "<redacted>"
    assert classes[0].reason_codes == ("<redacted>",)


def test_refuses_the_live_store(tmp_path: Path) -> None:
    store = _store(tmp_path)
    with pytest.raises(miner.MiningError):
        miner.mine(store, _classify([]), live=[store])
    link = tmp_path / "alias.db"
    try:
        link.symlink_to(store)
    except OSError:
        return
    with pytest.raises(miner.MiningError):
        miner.mine(link, _classify([]), live=[store])


def test_live_store_paths_include_the_configured_home(tmp_path: Path) -> None:
    paths = miner.live_store_paths({"HOL_GUARD_HOME": str(tmp_path)})
    assert paths[0] == tmp_path / "guard.db"
    assert paths[-1].name == "guard.db"


def test_a_store_without_approval_rows_mines_nothing(tmp_path: Path) -> None:
    store = tmp_path / "empty.db"
    sqlite3.connect(store).close()
    assert miner.mine(store, _classify([]), live=[]) == []
    assert "No browser approval rows" in miner.render([])


@pytest.mark.parametrize(
    "reply",
    [
        None,
        {"ok": False, "error": {"code": "store_unavailable", "message": "No store."}},
        {"ok": False},
        {"ok": True},
    ],
)
def test_a_runtime_failure_stops_the_run_instead_of_reading_as_no_rows(tmp_path: Path, reply) -> None:
    with pytest.raises(miner.MiningError):
        miner.mine(_store(tmp_path), lambda _home, _request_id: reply, live=[])


def test_a_missing_runtime_binary_is_a_mining_error(tmp_path: Path) -> None:
    classify = miner.native_classifier(tmp_path / "missing-runtime")
    with pytest.raises(miner.MiningError):
        classify(tmp_path, "r-01")
