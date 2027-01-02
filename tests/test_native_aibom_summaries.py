"""The AIBOM summaries adapter only reads a complete, request-bound reply."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from codex_plugin_scanner.guard import aibom_reporting, native_aibom_summaries, native_execution
from codex_plugin_scanner.guard.inventory_contract_models import (
    GuardAgentInventoryDrift,
    GuardAgentInventoryFinding,
    GuardAgentInventoryItem,
    GuardAgentInventorySnapshot,
    GuardInventorySource,
)
from codex_plugin_scanner.guard.native_context import _canonical_request_sha256

_PAYLOAD = {
    "layer_summary": {"skills": 1, "generatedAt": "2026-10-22T00:00:00Z"},
    "trust": {"eligible": 1, "covered": 1},
    "drift": {"total": 0},
}


def _snapshot(metadata: dict[str, object] | None = None) -> GuardAgentInventorySnapshot:
    item = GuardAgentInventoryItem(
        item_id="skill-one",
        item_kind="skill",
        display_name="Example",
        description="",
        source_fingerprint="fingerprint",
        content_hash="content",
        capability_categories=(),
        risk_level="low",
        metadata={} if metadata is None else metadata,
    )
    return GuardAgentInventorySnapshot(
        snapshot_id="snapshot-one",
        agent_id="test-agent",
        agent_type="codex",
        generated_at="2026-10-22T00:00:00Z",
        items=(item,),
        findings=tuple(
            GuardAgentInventoryFinding(identifier, "hol-detector", "low", "high", "Example", "skill-one", "test")
            for identifier in ("f1", "f2")
        ),
        sources=(GuardInventorySource("source-one", "config", "available"),),
        drift=(GuardAgentInventoryDrift("drift-one", "skill-one", "new", None, "candidate"),),
        redaction_report={"rawSecretsIncluded": False, "redactedFields": ["launch_command"]},
    )


def _install(
    monkeypatch: pytest.MonkeyPatch, mutate, *, presentation: bool = False
) -> tuple[list[tuple[str, object]], list[dict[str, Any]]]:
    recorded: list[tuple[str, object]] = []
    sent: list[dict[str, Any]] = []

    def fake(*, request, response_schema, record_success, status, **_kwargs) -> dict[str, Any]:
        assert record_success is False
        assert status.identity.sha256 == "0" * 64
        sent.append(request)
        result: dict[str, Any] = {
            "schema": response_schema,
            "request_id": request["request_id"],
            # The resident answers with the prefixed token.
            "request_sha256": "sha256:" + _canonical_request_sha256(request),
            "status": "ok",
            "code": "ok",
            "payload": {key: dict(value) for key, value in _PAYLOAD.items()},
        }
        mutate(result)
        return result

    monkeypatch.setattr(native_aibom_summaries, "ensure_resident_prerequisite", lambda _home: True)
    monkeypatch.setattr(native_execution, "_resident_request", fake)
    monkeypatch.setattr(
        native_aibom_summaries,
        "native_runtime_status",
        lambda: SimpleNamespace(
            identity=SimpleNamespace(sha256="0" * 64),
            capabilities=SimpleNamespace(
                features=("aibom-report-summaries-v1", "aibom-report-presentation-v1")
                if presentation
                else ("aibom-report-summaries-v1",)
            ),
        ),
    )
    monkeypatch.setattr(
        native_aibom_summaries,
        "native_record_resident_success",
        lambda *_args: recorded.append(("success", None)),
    )
    monkeypatch.setattr(
        native_aibom_summaries,
        "native_record_resident_failure",
        lambda *_args, reason: recorded.append(("failure", reason)),
    )
    return recorded, sent


def _call(tmp_path, snapshots=None):
    return native_aibom_summaries.report_summaries(
        (_snapshot(),) if snapshots is None else snapshots,
        generated_at="2026-10-22T00:00:00Z",
        guard_home=tmp_path,
    )


def test_a_bound_reply_returns_the_three_summaries_and_records_success(monkeypatch, tmp_path) -> None:
    recorded, _sent = _install(monkeypatch, lambda result: None)
    layer_summary, trust, drift = _call(tmp_path)
    assert layer_summary == _PAYLOAD["layer_summary"]
    assert trust == _PAYLOAD["trust"]
    assert drift == _PAYLOAD["drift"]
    assert recorded == [("success", None)]


def test_the_request_carries_counts_and_every_metadata_key(monkeypatch, tmp_path) -> None:
    _recorded, sent = _install(monkeypatch, lambda result: None)
    _call(tmp_path, (_snapshot({"sourceLinks": [{"url": "one"}]}),))
    row = sent[0]["snapshots"][0]
    assert row["finding_count"] == 2
    assert row["source_count"] == 1
    assert row["drift_states"] == ["new"]
    item = row["items"][0]
    # Every key travels on every item: one the request omits digests
    # differently on each side and the reply never binds to it.
    assert item["source_links"] == [None]
    assert item["trust_resolution"] is None
    assert item["source_of_truth"] is None


def test_metadata_the_grammar_cannot_read_travels_as_null(monkeypatch, tmp_path) -> None:
    _recorded, sent = _install(monkeypatch, lambda result: None)
    _call(tmp_path, (_snapshot({"trustResolution": "not-an-object", "sourceOfTruth": 7}),))
    item = sent[0]["snapshots"][0]["items"][0]
    assert item["trust_resolution"] is None
    assert item["source_of_truth"] is None


def test_large_metadata_travels_as_the_shape_the_grammar_reads(monkeypatch, tmp_path) -> None:
    _recorded, sent = _install(monkeypatch, lambda result: None)
    detail = {"evidence": ["x" * 4096] * 2048}
    metadata: dict[str, object] = {
        "trustResolution": {"trustScore": 64, **detail},
        "sourceLinks": [detail, detail, detail],
        "sourceOfTruth": detail,
    }
    _call(tmp_path, (_snapshot(metadata),))
    item = sent[0]["snapshots"][0]["items"][0]
    assert item["trust_resolution"] == {"trustScore": 64}
    assert item["source_links"] == [None, None, None]
    assert item["source_of_truth"] == {}


def test_a_trust_resolution_without_a_numeric_score_travels_as_an_empty_object(monkeypatch, tmp_path) -> None:
    _recorded, sent = _install(monkeypatch, lambda result: None)
    _call(tmp_path, (_snapshot({"trustResolution": {"trustScore": "high", "notes": "n"}}),))
    assert sent[0]["snapshots"][0]["items"][0]["trust_resolution"] == {}


@pytest.mark.parametrize(
    "mutate",
    [
        lambda result: result.update(request_sha256="sha256:" + "0" * 64),
        # The bare hex of the right request is still the wrong token.
        lambda result: result.update(request_sha256=result["request_sha256"].removeprefix("sha256:")),
        lambda result: result.update(request_id="other"),
        lambda result: result.update(code="other"),
        lambda result: result.update(payload="nope"),
        lambda result: result["payload"].pop("trust"),
        lambda result: result["payload"].update(extra={}),
        lambda result: result["payload"].update(drift=[]),
    ],
)
def test_an_unusable_reply_raises_the_adapter_error_and_records_a_failure(monkeypatch, tmp_path, mutate) -> None:
    recorded, _sent = _install(monkeypatch, mutate)
    with pytest.raises(native_aibom_summaries.NativeAibomSummariesError):
        _call(tmp_path)
    assert recorded == [("failure", "native_aibom_report_summaries_result")]


def test_a_missing_resident_reply_leaves_recording_to_the_transport(monkeypatch, tmp_path) -> None:
    recorded, _sent = _install(monkeypatch, lambda result: None)
    monkeypatch.setattr(native_execution, "_resident_request", lambda **_kwargs: None)
    with pytest.raises(native_aibom_summaries.NativeAibomSummariesError, match="unavailable"):
        _call(tmp_path)
    assert recorded == []


def test_the_reporting_seams_fail_closed_when_the_resident_is_gone(monkeypatch) -> None:
    def unavailable(*_args, **_kwargs):
        raise native_aibom_summaries.NativeAibomSummariesError("native_aibom_report_summaries_unavailable")

    monkeypatch.setattr(native_aibom_summaries, "report_summaries", unavailable)
    with pytest.raises(native_aibom_summaries.NativeAibomSummariesError):
        aibom_reporting.summarize_aibom_layers((), generated_at="now")


def _project(tmp_path: Path, *, markdown: bool = True) -> native_aibom_summaries.ReportProjection:
    return native_aibom_summaries.project_report(
        (_snapshot({"sourceLinks": [{"url": "not-on-wire"}]}),),
        generated_at="2026-10-22T00:00:00Z",
        guard_home=tmp_path,
        markdown_rows=(
            [{"artifact_name": "Example", "present": True, "launch_command": "not-on-wire"}] if markdown else None
        ),
    )


def test_matching_runtime_supplies_redaction_and_markdown_without_secrets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    responses = iter(
        [
            {"header": "heading\n", "body": "", "footer": "ending\n"},
            {"header": "", "body": "native Markdown marker\n", "footer": ""},
        ]
    )

    def add_projection(result: dict[str, Any]) -> None:
        result["payload"]["presentation"] = {
            "redaction_report": {
                "rawValuesIncluded": False,
                "redactedFields": ["launch_command"],
                "symlinkItems": 1,
                "snapshots": 1,
            },
            "markdown": next(responses),
        }

    recorded, sent = _install(monkeypatch, add_projection, presentation=True)
    answer = _project(tmp_path)
    assert answer.markdown == "heading\nnative Markdown marker\nending\n"
    assert answer.redaction_report["symlinkItems"] == 1
    assert len(sent) == 2
    assert sent[0]["presentation"]["markdown_rows"] == []
    assert sent[0]["presentation"]["rows_only"] is False
    assert sent[1]["presentation"]["markdown_rows"] == [{"cells": ["Example", "", "", "", ""], "present": True}]
    assert sent[1]["presentation"]["rows_only"] is True
    assert sent[1]["snapshots"] == []
    assert "not-on-wire" not in str(sent)
    assert recorded == [("success", None), ("success", None)]


def test_older_runtime_uses_bound_v1_and_preserves_the_export(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import native_aibom_presentation as display

    recorded, sent = _install(monkeypatch, lambda result: None)
    calls = []

    def native(feature, command, wire, **options):
        assert feature == display._FEATURE and command == "aibom-report-display"
        assert options["allow_bundled_helper"] and options["reject_duplicate_reply_keys"]
        operation = json.loads(wire)["operation"]
        calls.append(operation["kind"])
        if operation["kind"] == "redaction":
            assert operation["observations"][0]["items"] == [[False, True]]
            result = {
                "rawValuesIncluded": False,
                "redactedFields": ["launch_command"],
                "symlinkItems": 1,
                "snapshots": 1,
            }
        elif operation["kind"] == "frame":
            result = {"header": "heading\n", "footer": "ending\n"}
        else:
            assert operation["kind"] == "rows"
            result = {"body": "| Example |  |  |  |  | yes |\n"}
        return {
            "schema": display._SCHEMA,
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "result": result,
        }

    monkeypatch.setattr(display, "runtime_answer", native)
    answer = _project(tmp_path)
    assert answer.markdown == "heading\n| Example |  |  |  |  | yes |\nending\n"
    assert calls == ["redaction", "frame", "rows"]
    assert answer.redaction_report == {
        "rawValuesIncluded": False,
        "redactedFields": ["launch_command"],
        "symlinkItems": 1,
        "snapshots": 1,
    }
    assert len(sent) == 1 and "presentation" not in sent[0]
    assert recorded == [("success", None)]


def test_new_capability_with_a_legacy_answer_cannot_trigger_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    recorded, sent = _install(monkeypatch, lambda result: None, presentation=True)
    with pytest.raises(native_aibom_summaries.NativeAibomSummariesError, match="invalid_result"):
        _project(tmp_path)
    assert len(sent) == 1
    assert recorded == [("failure", "native_aibom_report_summaries_result")]


def test_new_capability_transport_failure_never_retries_the_legacy_shape(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _install(monkeypatch, lambda result: None, presentation=True)
    calls: list[dict[str, object]] = []

    def unavailable(*, request: dict[str, object], **_kwargs: object) -> None:
        calls.append(request)

    monkeypatch.setattr(native_execution, "_resident_request", unavailable)
    with pytest.raises(native_aibom_summaries.NativeAibomSummariesError, match="unavailable"):
        _project(tmp_path, markdown=False)
    assert len(calls) == 1
    assert "presentation" in calls[0]


def test_valid_aggregate_above_the_resident_limit_partitions_in_input_order() -> None:
    rows: list[dict[str, object]] = [
        {"artifact_name": f"artifact-{index:04}-" + "x" * 1500, "present": True} for index in range(3000)
    ]
    pages = list(native_aibom_summaries._markdown_pages(rows))
    assert len(pages) > 16
    assert sum(len(str(page)) for page in pages) > 4 * 1024 * 1024
    assert max(len(str(page)) for page in pages) < 260 * 1024
    names = []
    for page in pages:
        batch = page["markdown_rows"]
        assert isinstance(batch, list)
        for row in batch:
            names.append(row["cells"][0])
    assert names == [row["artifact_name"] for row in rows]
