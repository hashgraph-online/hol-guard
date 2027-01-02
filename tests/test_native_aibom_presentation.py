"""Native display transport: bounded pages, no raw metadata, bound results."""

from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

import pytest
from codex_plugin_scanner.guard import native_aibom_presentation as display


@pytest.mark.parametrize("corruption", [None, "digest", "schema", "extra", "result", "none"])
def test_native_display_binding(monkeypatch, corruption):
    def native(feature, command, wire, **options):
        assert feature == display._FEATURE and command == "aibom-report-display"
        assert options["allow_bundled_helper"] and options["reject_duplicate_reply_keys"]
        reply = {
            "schema": display._SCHEMA,
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "result": {"body": "native"},
        }
        if corruption == "digest":
            reply["request_sha256"] = "0" * 64
        elif corruption == "schema":
            reply["schema"] = "invalid"
        elif corruption == "extra":
            reply["extra"] = "invalid"
        elif corruption == "result":
            reply["result"] = []
        elif corruption == "none":
            return None
        return reply

    monkeypatch.setattr(display, "runtime_answer", native)
    if corruption is None:
        assert display.markdown_page({"markdown_rows": []}) == "native"
    else:
        with pytest.raises(display.NativeAibomPresentationError):
            display.markdown_page({"markdown_rows": []})


def test_chunked_redaction_carries_snapshot_once_and_discards_raw_metadata(monkeypatch):
    snapshot = SimpleNamespace(
        redaction_report={"rawSecretsIncluded": True, "redactedFields": ["env"]},
        items=[SimpleNamespace(metadata={"sourceLinks": [{"url": "private-content"}]})] * 32_000,
    )
    observations = []

    def native(_feature, _command, wire, **_options):
        assert len(wire) <= display._LIMIT
        assert "private-content" not in wire
        operation = json.loads(wire)["operation"]
        observations.extend(operation["observations"])
        previous = operation["state"] or {
            "rawValuesIncluded": False,
            "redactedFields": [],
            "symlinkItems": 0,
            "snapshots": 0,
        }
        snapshots = sum(1 for row in operation["observations"] if row["snapshot"] is not None)
        assert all(item == [False, True] for row in operation["observations"] for item in row["items"])
        result = {
            "rawValuesIncluded": True,
            "redactedFields": ["env"],
            "symlinkItems": previous["symlinkItems"] + sum(len(row["items"]) for row in operation["observations"]),
            "snapshots": previous["snapshots"] + snapshots,
        }
        return {
            "schema": display._SCHEMA,
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "result": result,
        }

    monkeypatch.setattr(display, "runtime_answer", native)
    assert display.aggregate_redaction_report((snapshot,)) == {
        "rawValuesIncluded": True,
        "redactedFields": ["env"],
        "symlinkItems": 32_000,
        "snapshots": 1,
    }
    assert sum(row["snapshot"] is not None for row in observations) == 1
