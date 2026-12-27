"""Parity of the native guard sessions, operations and client-lease store methods.

The vectors were produced by the original Python store mixin (never by Rust).
These tests check that (1) the Python wrappers and test shims translate every recorded call to
the recorded wire arguments and shape the recorded raw rows into the recorded
results, (2) the tables the store creates are the tables the original wrote,
and (3) every recorded call replays through the real resident with the
recorded result, error and post-step table state.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_guard_store, store_review_event_outbox, store_sessions
from codex_plugin_scanner.guard.store import GuardStore
from tests import native_store_shims
from tests.native_store_shims import attach_guard_client, renew_guard_client_attachment

# pyright: reportAny=false, reportPrivateUsage=false, reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false

DATA_DIR = Path(__file__).resolve().parents[1] / "rust/crates/guard-runtime/testdata/guard_store"
VECTORS: dict[str, Any] = json.loads((DATA_DIR / "guard_sessions_vectors.json").read_text(encoding="utf-8"))
sys.path.insert(0, str(DATA_DIR))
from guard_sessions_scenarios import SCENARIOS  # noqa: E402

ERROR_CODES = {
    "ValueError": "native_guard_store_value_error",
    "RuntimeError": "native_guard_store_runtime_error",
    "IntegrityError": "native_guard_store_integrity_error",
}
SCENARIO_STEPS = {scenario["name"]: scenario["steps"] for scenario in SCENARIOS}
JSON_SUFFIX = "_json"


def _cases() -> list[tuple[str, int, dict[str, Any], dict[str, Any]]]:
    return [
        (scenario["name"], index, source, step)
        for scenario in VECTORS["scenarios"]
        for index, (source, step) in enumerate(zip(SCENARIO_STEPS[scenario["name"]], scenario["steps"], strict=True))
        if "sql" not in source
    ]


def _invoke(store: GuardStore, source: dict[str, Any]) -> object:
    args, kwargs = source.get("args", ()), source.get("kwargs", {})
    # Ops only tests reach have no store wrapper; their shim takes the store first.
    shim = getattr(native_store_shims, source["method"], None)
    if shim is not None:
        return shim(store, *args, **kwargs)
    return getattr(store, source["method"])(*args, **kwargs)


def _pin_clock(monkeypatch: pytest.MonkeyPatch, lease_ids: Any) -> None:
    monkeypatch.setattr(store_sessions, "_utc_now_iso", lambda: VECTORS["now"])
    monkeypatch.setattr(native_store_shims, "uuid4", lambda: SimpleNamespace(hex=next(lease_ids)))


def _expected_wire(step: dict[str, Any]) -> dict[str, Any]:
    return {key: VECTORS["now"] if value == "<NOW>" else value for key, value in step["wire_args"].items()}


def test_every_scenario_has_matching_recorded_steps() -> None:
    assert len(VECTORS["scenarios"]) >= 5
    for scenario in VECTORS["scenarios"]:
        assert len(scenario["steps"]) == len(SCENARIO_STEPS[scenario["name"]])


@pytest.mark.parametrize(("name", "index", "source", "step"), _cases(), ids=lambda value: str(value)[:24])
def test_wrappers_send_the_recorded_wire_arguments(
    name: str,
    index: int,
    source: dict[str, Any],
    step: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    captured: list[tuple[str, object]] = []
    real_call = store_review_event_outbox.native_guard_store_call

    def capture(**kwargs: Any) -> tuple[object, int | None]:
        # Other stores can read activation state on a background thread.
        # Do not record those calls or return this fixture's staged reply to them.
        if kwargs["prerequisite_store"] is not store:
            return real_call(**kwargs)
        captured.append((kwargs["method"], json.loads(json.dumps(kwargs["args"]))))
        if step["error"] is not None:
            native_guard_store._raise_for_code(
                ERROR_CODES[step["error"]["type"]], {"message": step["error"]["message"]}
            )
        return step["native_payload"], None

    monkeypatch.setattr(store_review_event_outbox, "native_guard_store_call", capture)
    _pin_clock(monkeypatch, iter([step["wire_args"].get("lease_id")]))
    label = f"{name}#{index} {step['label']}"
    if step["error"] is not None:
        with pytest.raises((ValueError, RuntimeError, sqlite3.IntegrityError)) as raised:
            _invoke(store, source)
        assert type(raised.value).__name__ == step["error"]["type"], label
        assert str(raised.value) == step["error"]["message"], label
    else:
        assert json.loads(json.dumps(_invoke(store, source))) == step["result"], label
    assert captured == [(step["method"], _expected_wire(step))], label


def test_wrappers_reject_an_unparsable_instant_before_calling_the_resident(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    calls: list[object] = []
    monkeypatch.setattr(store_review_event_outbox, "native_guard_store_call", lambda **kw: calls.append(kw))
    with pytest.raises(ValueError, match="Invalid isoformat string: 'later'"):
        attach_guard_client(
            store, client_id="c", surface="s", session_id=None, metadata={}, lease_seconds=5, now="later"
        )
    with pytest.raises(ValueError, match="Invalid isoformat string: 'later'"):
        renew_guard_client_attachment(store, client_id="c", lease_id="l", lease_seconds=5, now="later")
    assert calls == []


def test_wrappers_hand_the_resident_an_aware_instant(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    sent: list[str] = []

    def capture(**kwargs: Any) -> tuple[object, None]:
        sent.append(kwargs["args"]["now"])
        return None, None

    monkeypatch.setattr(store_review_event_outbox, "native_guard_store_call", capture)
    renew_guard_client_attachment(store, client_id="c", lease_id="l", lease_seconds=5, now="2026-01-01T00:00:00Z")
    renew_guard_client_attachment(store, client_id="c", lease_id="l", lease_seconds=5, now="2026-01-01T00:00:00")
    assert sent[0] == "2026-01-01T00:00:00Z"
    assert datetime.fromisoformat(sent[1]).tzinfo is not None
    assert datetime.fromisoformat(sent[1]) == datetime.fromisoformat("2026-01-01T00:00:00").astimezone()


def _schema_sql(path: Path) -> list[str]:
    connection = sqlite3.connect(path)
    try:
        return [
            row[0]
            for row in connection.execute(
                "select sql from sqlite_master where sql is not null "
                f"and tbl_name in ({','.join('?' * len(VECTORS['order_by']))}) "
                "order by case type when 'table' then 0 when 'index' then 1 else 2 end, rowid",
                tuple(VECTORS["order_by"]),
            )
        ]
    finally:
        connection.close()


def test_recorded_schema_equals_current_store_schema(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    assert _schema_sql(Path(store.path)) == VECTORS["schema_sql"]


def _decode(key: str, value: object) -> object:
    if not key.endswith(JSON_SUFFIX) or not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except ValueError:
        return value


def _decoded(row: dict[str, object]) -> dict[str, object]:
    # The resident re-serializes merged metadata compactly; compare decoded values.
    return {key: _decode(key, value) for key, value in row.items()}


def _dump(path: Path) -> dict[str, list[dict[str, object]]]:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    try:
        return {
            table: [_decoded(dict(row)) for row in connection.execute(f"select * from {table} order by {key}")]
            for table, key in VECTORS["order_by"].items()
        }
    finally:
        connection.close()


@pytest.mark.parametrize("scenario", VECTORS["scenarios"], ids=lambda scenario: scenario["name"])
def test_recorded_scenarios_replay_through_the_resident(
    scenario: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
    counter = iter(range(1, 1000))
    _pin_clock(monkeypatch, (f"{next(counter):032x}" for _ in range(1000)))
    store = GuardStore(tmp_path / "guard-home", prime_policy_integrity=False)
    path = Path(store.path)
    expected = _dump(path)
    assert expected == {table: [_decoded(row) for row in rows] for table, rows in scenario["seed"].items()}
    for index, (source, step) in enumerate(zip(SCENARIO_STEPS[scenario["name"]], scenario["steps"], strict=True)):
        label = f"{scenario['name']}#{index} {step['label']}"
        if "sql" in source:
            with sqlite3.connect(path) as connection:
                for statement, params in source["sql"]:
                    connection.execute(statement, params)
        elif step["error"] is not None:
            with pytest.raises((ValueError, RuntimeError, sqlite3.IntegrityError)) as raised:
                _invoke(store, source)
            assert type(raised.value).__name__ == step["error"]["type"], label
            if step["error"]["message_exact"]:
                assert str(raised.value) == step["error"]["message"], label
        else:
            assert json.loads(json.dumps(_invoke(store, source))) == step["result"], label
        expected.update({table: [_decoded(row) for row in rows] for table, rows in step["post_changed"].items()})
        assert _dump(path) == expected, label
