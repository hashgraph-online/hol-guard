"""The assessment summary may fall back only on explicit bound compatibility."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_guard_store as bridge

# pyright: reportAny=false, reportPrivateUsage=false, reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false, reportUnknownLambdaType=false


def _call(home: Path):
    return bridge.native_guard_store_call(
        store_path=home / "guard.db",
        guard_home=home,
        source="default",
        method="workspace_assessment_summary",
        args={"worktrees": [], "now": "synthetic-clock", "hash_key": "x" * 32, "max_bytes": 128 * 1024},
        deadline_monotonic=103.0,
    )


@pytest.mark.parametrize(
    ("case", "expected", "requests"),
    [
        ("old-selected", "legacy", 0),
        ("unavailable-selected", "refuse", 0),
        ("incompatible-selected", "refuse", 0),
        ("old-resident", "legacy", 1),
        ("stored-unsupported", "legacy", 1),
        ("summary-null", "summary", 1),
        ("summary-generation", "summary", 1),
        ("summary-body-generation", "summary-body", 1),
        ("unsupported-generation", "legacy", 1),
        ("wrong-request", "refuse", 1),
        ("wrong-digest", "refuse", 1),
        ("wrong-schema", "refuse", 1),
        ("generation", "refuse", 1),
        ("error-generation", "refuse", 1),
        ("null-generation", "refuse", 1),
        ("boolean-generation", "refuse", 1),
        ("negative-generation", "refuse", 1),
        ("string-generation", "refuse", 1),
        ("malformed-summary-generation", "refuse", 1),
        ("wrong-marker-generation", "refuse", 1),
        ("extra-field", "refuse", 1),
        ("wrong-error", "refuse", 1),
        ("wrong-marker", "refuse", 1),
        ("malformed-summary", "refuse", 1),
        ("no-frame", "refuse", 1),
    ],
)
def test_summary_compatibility_marker_is_not_an_ambiguous_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, expected: str, requests: int
) -> None:
    features = {bridge.GUARD_STORE_FEATURE}
    if case not in {"old-selected", "unavailable-selected", "incompatible-selected"}:
        features.add(bridge.WORKSPACE_ASSESSMENT_SUMMARY_FEATURE)
    status = SimpleNamespace(
        identity=SimpleNamespace(sha256="a" * 64),
        capabilities=SimpleNamespace(features=features),
        available=case != "unavailable-selected",
        compatible=case != "incompatible-selected",
    )
    monkeypatch.setattr(bridge, "ensure_resident_prerequisite", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(bridge.time, "monotonic", lambda: 100.0)
    monkeypatch.setattr(bridge, "native_runtime_status", lambda: status)
    failures: list[str] = []
    successes: list[str] = []
    monkeypatch.setattr(bridge, "native_record_resident_failure", lambda *_args, reason: failures.append(reason))
    monkeypatch.setattr(bridge, "native_record_resident_success", lambda identity, _home: successes.append(identity))
    observed: list[dict[str, Any]] = []

    def resident(**kwargs: Any):
        observed.append(kwargs)
        assert kwargs["required_feature"] == bridge.WORKSPACE_ASSESSMENT_SUMMARY_FEATURE
        request = kwargs["request"]
        result: dict[str, Any] = {
            "schema": "guard-store-result.v1",
            "request_id": request["request_id"],
            "request_sha256": "sha256:" + bridge._canonical_request_sha256(bridge._digest_material(request)),
            "status": "error",
            "code": "native_guard_store_invalid",
            "payload": {"message": "native_guard_store_method_unknown"},
        }
        if case == "no-frame":
            return None
        if case == "wrong-request":
            result["request_id"] = "someone-else"
        elif case == "wrong-digest":
            result["request_sha256"] = "sha256:" + "b" * 64
        elif case == "wrong-schema":
            result["schema"] = "not-the-store"
        elif case in {"generation", "error-generation"}:
            result["outbox_generation"] = 4
            if case == "error-generation":
                result["code"] = "native_guard_store_busy"
                result["payload"] = {"message": "busy"}
        elif case == "extra-field":
            result["unexpected"] = True
        elif case == "wrong-error":
            result["payload"] = {"message": "native_guard_store_unavailable"}
        elif case in {"stored-unsupported", "wrong-marker", "summary-null", "malformed-summary"}:
            result["status"], result["code"] = "ok", "ok"
            result["payload"] = {
                "stored-unsupported": {"kind": "legacy_projection_required"},
                "wrong-marker": {"kind": "legacy_projection_required", "extra": True},
                "summary-null": {"kind": "summary", "answer": {"payload": None}},
                "malformed-summary": {"kind": "summary", "answer": {"payload": {"raw": "not a summary"}}},
            }[case]
        if case in {
            "summary-generation",
            "summary-body-generation",
            "unsupported-generation",
            "null-generation",
            "boolean-generation",
            "negative-generation",
            "string-generation",
            "malformed-summary-generation",
            "wrong-marker-generation",
        }:
            result["status"], result["code"] = "ok", "ok"
            result["payload"] = {"kind": "summary", "answer": {"payload": None}}
            result["outbox_generation"] = {
                "null-generation": None,
                "boolean-generation": True,
                "negative-generation": -1,
                "string-generation": "4",
            }.get(case, 4)
            if case == "summary-body-generation":
                result["payload"] = {
                    "kind": "summary",
                    "answer": {
                        "payload": {
                            "schemaVersion": "guard.workspace-assessment-sync.v1",
                            "generatedAt": "synthetic-clock",
                            "worktrees": [],
                        },
                        "digest": "a" * 64,
                    },
                }
            elif case == "unsupported-generation":
                result["payload"] = {"kind": "legacy_projection_required"}
            elif case == "malformed-summary-generation":
                result["payload"] = {"kind": "summary", "answer": {"payload": {"raw": "not a summary"}}}
            elif case == "wrong-marker-generation":
                result["payload"] = {"kind": "legacy_projection_required", "extra": True}
        return result

    monkeypatch.setattr(bridge, "_resident_request", resident)
    if expected == "refuse":
        with pytest.raises(bridge.NativeGuardStoreUnavailable):
            _call(tmp_path)
    elif expected == "legacy":
        assert _call(tmp_path) == (
            {"kind": "legacy_projection_required"},
            4 if case == "unsupported-generation" else None,
        )
    elif expected == "summary-body":
        result, generation = _call(tmp_path)
        assert generation == 4
        assert result == {
            "kind": "summary",
            "answer": {
                "payload": {
                    "schemaVersion": "guard.workspace-assessment-sync.v1",
                    "generatedAt": "synthetic-clock",
                    "worktrees": [],
                },
                "digest": "a" * 64,
            },
        }
    else:
        assert _call(tmp_path) == (
            {"kind": "summary", "answer": {"payload": None}},
            4 if case == "summary-generation" else None,
        )
    assert len(observed) == requests
    if case in {"old-selected", "unavailable-selected", "incompatible-selected", "no-frame"}:
        assert failures == [] and successes == []
    elif case in {"wrong-request", "wrong-digest"}:
        assert failures == ["native_guard_store_binding"] and successes == []
    elif case == "wrong-error" or expected != "refuse":
        # A correctly bound, well-formed native error is a usable transport
        # response even though the operation itself raises.
        assert failures == [] and successes == ["a" * 64]
    else:
        assert failures == ["native_guard_store_response_invalid"] and successes == []
