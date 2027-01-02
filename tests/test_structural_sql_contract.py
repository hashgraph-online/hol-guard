"""Historical byte spelling for shared native/compatibility SQLite declarations."""

import ast
import hashlib
import json
import os
import sys
from importlib.resources import files
from pathlib import Path

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import store_structural_sql as contract

_SCHEMA_PATHS = (
    "store_command_activity_schema.py",
    "store_command_shadow_schema.py",
    "store_connection_schema.py",
    "store_local_cli_schema.py",
    "store_receipt_rollup_schema.py",
    "store_review_event_outbox_schema.py",
    "store_review_event_wake_schema.py",
    "store_workspace_assessment_schema.py",
)
_HISTORICAL_SHA = "ad81332d203df8577cd57990bcd40bf5b4138e684c96c758c524840030b3a5f1"


def test_all_historical_structural_sql_bytes():
    if os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") == "1":
        assert sys.prefix != sys.base_prefix
        assert Path(codex_plugin_scanner.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    root = files("codex_plugin_scanner").joinpath("guard")
    rows = []
    for name in _SCHEMA_PATHS:
        tree = ast.parse(root.joinpath(name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name) or node.func.id != "_schema_sql":
                continue
            args = [ast.literal_eval(arg) for arg in node.args]
            key = args[0]
            style = args[1] if len(args) > 1 else "raw"
            indent = args[2] if len(args) > 2 else 0
            digest = hashlib.sha256(contract.schema_sql(*args).encode()).hexdigest()
            rows.append((name, key, style, indent, digest))
    assert len(rows) == 150
    material = json.dumps(sorted(rows), separators=(",", ":"), ensure_ascii=True).encode()
    assert hashlib.sha256(material).hexdigest() == _HISTORICAL_SHA


def test_pinned_sql_resource_refuses_changed_bytes(monkeypatch):
    contract._statements.cache_clear()
    monkeypatch.setattr(contract, "_SCHEMA_SHA", "0" * 64)
    try:
        with pytest.raises(ValueError, match="digest mismatch"):
            contract._statements()
    finally:
        contract._statements.cache_clear()
