"""Task coverage must not turn protocol omissions into release changes."""

import json
from pathlib import Path

import pytest
from codex_plugin_scanner.capabilities import observed_capability_drift
from codex_plugin_scanner.capability_snapshot import json_hash
from codex_plugin_scanner.release_diff import build_release_diff
from codex_plugin_scanner.release_diff_native_reply import valid_reply
from codex_plugin_scanner.task_coverage import TASK_LABEL, task_absence_measured
from jsonschema import Draft202012Validator
from tests.release_diff_fixture import release_payload, snapshot

pytestmark = pytest.mark.usefixtures("native_hook_force")


def task_side(version, *, tasks=False, extra=(), revision="same", score=80, findings=()):
    caps = ["tools", *extra, *(["tasks"] if tasks else [])]
    labels = sorted(["transport:stdio", *(f"capability:{name}" for name in caps)])
    payload = release_payload(revision=revision, score=score, findings=list(findings), capabilities=labels)
    universal = payload["universal"]
    receipt = {
        "name": None,
        "transport": "stdio",
        "protocolVersion": version,
        "capabilities": caps,
        "redacted": True,
        "timedOut": False,
        "discoveryComplete": True,
        "exitCode": 0,
        "evidenceHash": "a" * 64,
        "toolInventorySha256": "b" * 64,
    }
    behavior = {
        "type": "behavior",
        "producer": "plugin-scanner",
        "scannerVersion": "3.64.0",
        "rulesetVersion": "security-score.v3",
        "sourceRevision": revision,
        "packageDigest": None,
        "collectedAt": "2026-11-28T00:00:00Z",
        "expiresAt": "2026-11-29T00:00:00Z",
        "coverage": universal["coverage"],
        "redactionState": "redacted",
        "verificationPass": True,
        "receipts": [receipt],
    }
    behavior["evidenceHash"] = json_hash(behavior)
    universal["evidence"] = [behavior]
    return payload


def _behavior(payload):
    return payload["universal"]["evidence"][0]


def _rehash(behavior):
    behavior["evidenceHash"] = json_hash({key: value for key, value in behavior.items() if key != "evidenceHash"})


def _compare(current, previous):
    return build_release_diff(current, previous)


def _measured(payload):
    universal = payload["universal"]
    return task_absence_measured(universal["capabilitySnapshot"], universal.get("evidence"), universal["artifact"])


@pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18", "2026-07-28", None, "2025-11-25"])
@pytest.mark.parametrize("reverse", [False, True])
def test_task_release_delta_requires_measured_absence(version, reverse):
    absent = task_side(version)
    observed = task_side("2025-11-25", tasks=True)
    current, baseline = (observed, absent) if reverse else (absent, observed)
    result = _compare(current, baseline)
    assert valid_reply(result)
    if version == "2025-11-25":
        assert _measured(absent)
        assert result["status"] == "changed"
        assert result["capabilities"] == {
            "status": "compared",
            "added": [TASK_LABEL] if reverse else [],
            "removed": [] if reverse else [TASK_LABEL],
        }
        assert "reason" not in result
    else:
        assert not _measured(absent)
        assert result["status"] == "unknown"
        assert result["reason"] == "task_coverage_unavailable"
        assert result["capabilities"] == {"status": "unknown", "added": [], "removed": []}
    assert result["mcpToolInventory"] == "unchanged"


@pytest.mark.parametrize("second_version", ["2025-11-25", "2025-03-26", "2025-06-18", "2026-07-28"])
def test_all_stdio_sessions_must_measure_absence(second_version):
    absent = task_side("2025-11-25")
    behavior = _behavior(absent)
    behavior["receipts"].append({**behavior["receipts"][0], "protocolVersion": second_version})
    _rehash(behavior)
    assert _measured(absent) is (second_version == "2025-11-25")
    result = _compare(absent, task_side("2025-11-25", tasks=True))
    assert result["capabilities"]["removed"] == ([TASK_LABEL] if second_version == "2025-11-25" else [])


@pytest.mark.parametrize(
    "change",
    [
        "missing_evidence",
        "remote_mixed",
        "remote_only",
        "failed",
        "incomplete",
        "invalid_receipt_hash",
        "stale_entry_hash",
        "foreign_revision",
        "foreign_surface",
        "redaction",
        "timeout",
        "missing_exit",
        "mismatched_observed",
        "task_in_receipt",
        "unknown_receipt",
        "oversized_record",
    ],
)
def test_unproven_task_absence_never_reports_removal(change):
    absent = task_side("2025-11-25")
    universal = absent["universal"]
    behavior = _behavior(absent)
    receipt = behavior["receipts"][0]
    if change == "missing_evidence":
        universal.pop("evidence")
    elif change == "remote_mixed":
        universal["evidence"].append({"type": "remote"})
    elif change == "remote_only":
        universal["evidence"] = [{"type": "remote"}]
        universal["capabilitySnapshot"] = snapshot(["transport:streamable-http", "capability:tools"])
    elif change == "failed":
        behavior["verificationPass"] = False
    elif change == "incomplete":
        receipt["discoveryComplete"] = False
    elif change == "invalid_receipt_hash":
        receipt["evidenceHash"] = "not-a-digest"
    elif change == "foreign_revision":
        behavior["sourceRevision"] = "elsewhere"
    elif change == "foreign_surface":
        behavior["surfaceDigest"] = "c" * 64
    elif change == "redaction":
        receipt["redacted"] = False
    elif change == "timeout":
        receipt["timedOut"] = True
    elif change == "missing_exit":
        receipt.pop("exitCode")
    elif change == "mismatched_observed":
        receipt["capabilities"] = ["tools", "resources"]
    elif change == "task_in_receipt":
        receipt["capabilities"] = ["tools", "tasks"]
    elif change == "unknown_receipt":
        receipt["capabilities"] = ["tools", "unknown"]
    elif change == "oversized_record":
        behavior["coverage"] = {"oversized": "x" * (512 * 1024)}
    if change == "stale_entry_hash":
        receipt["protocolVersion"] = "2025-06-18"
        # Deliberately preserve the old November digest, then invert the field.
        _rehash(behavior)
        receipt["protocolVersion"] = "2025-11-25"
    else:
        _rehash(behavior)
    assert not _measured(absent)
    result = _compare(absent, task_side("2025-11-25", tasks=True))
    assert TASK_LABEL not in result["capabilities"]["removed"]
    assert result["capabilities"]["status"] == "unknown"


@pytest.mark.parametrize("reverse", [False, True])
def test_task_declaration_only_changes_remain_comparable(reverse):
    absent = release_payload(revision="same", score=80, findings=[], capabilities=[])
    observed = release_payload(revision="same", score=80, findings=[], capabilities=[])
    observed["universal"]["capabilitySnapshot"] = snapshot([], [TASK_LABEL])
    absent["universal"]["capabilitySnapshot"] = snapshot([], ["capability:tools"])
    current, baseline = (observed, absent) if reverse else (absent, observed)
    result = _compare(current, baseline)
    assert result["capabilities"] == {
        "status": "compared",
        "added": [TASK_LABEL if reverse else "capability:tools"],
        "removed": ["capability:tools" if reverse else TASK_LABEL],
    }
    assert "reason" not in result


def test_unknown_tasks_keep_known_capabilities_score_findings_and_inventory():
    before = task_side("2025-11-25", tasks=True)
    after = task_side(
        "2025-03-26",
        extra=("resources",),
        score=81,
        findings=({"ruleId": "SYNTHETIC_RULE", "severity": "low"},),
    )
    result = _compare(after, before)
    assert result["status"] == "changed"
    assert result["reason"] == "task_coverage_unavailable"
    assert result["capabilities"] == {"status": "unknown", "added": ["capability:resources"], "removed": []}
    assert result["scoreChange"] == 1
    assert result["findings"]["new"][0]["ruleId"] == "SYNTHETIC_RULE"
    assert result["mcpToolInventory"] == "unchanged"
    assert valid_reply(result)
    root = Path(__file__).parents[1]
    schema = json.loads((root / "schemas" / "scan-result.v1.json").read_text(encoding="utf-8"))
    Draft202012Validator({"$ref": "#/$defs/releaseDiff", "$defs": schema["$defs"]}).validate(result)


@pytest.mark.parametrize("measured", [False, True])
def test_history_uses_current_measurement_but_never_invents_prior_absence(measured):
    previous = task_side("2025-11-25", tasks=True)["universal"]["capabilitySnapshot"]
    current = task_side("2025-11-25" if measured else "2025-03-26", extra=("resources",))
    snapshot_now = current["universal"]["capabilitySnapshot"]
    drift = observed_capability_drift(snapshot_now, previous, current_task_absence=lambda: _measured(current))
    assert drift["status"] == ("changed" if measured else "unknown")
    assert drift["changedCapabilities"] == [
        "added:capability:resources",
        *(["removed:capability:tasks"] if measured else []),
    ]

    def unexpected():
        pytest.fail("A current positive observation cannot establish past absence")

    inverse = observed_capability_drift(previous, snapshot_now, current_task_absence=unexpected)
    assert inverse["status"] == "unknown"
    assert inverse["changedCapabilities"] == ["removed:capability:resources"]
    assert observed_capability_drift(previous, previous, current_task_absence=unexpected)["status"] == "unchanged"
    root = Path(__file__).parents[1]
    schema = json.loads((root / "schemas" / "scan-result.v1.json").read_text(encoding="utf-8"))
    Draft202012Validator({"$ref": "#/$defs/universalDrift", "$defs": schema["$defs"]}).validate(inverse)


def test_public_task_evidence_accounts_for_ascii_json_escape_and_numeric_size():
    # The old estimate charged six bytes per scalar and eight per number.
    # Both examples exceeded the canonical limit but passed that estimate.
    astral = {"coverage": "\U0001f642" * 50_000}
    numbers = {"padding": "\u0100" * 85_000, "numbers": [(1 << 64) - 1] * 1_000}
    for record in (astral, numbers):
        assert len(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()) > 512 * 1024
        current = task_side("2025-11-25")
        behavior = _behavior(current)
        behavior["coverage"] = record
        _rehash(behavior)
        assert not _measured(current)
    current = task_side("2025-11-25")
    behavior = _behavior(current)
    behavior["coverage"] = {"coverage": "\U0001f642" * 1_000, "number": (1 << 64) - 1}
    _rehash(behavior)
    assert _measured(current)


def test_oversized_astral_receipt_does_not_prove_task_removal():
    current = task_side("2025-11-25")
    behavior = _behavior(current)
    behavior["coverage"] = {"oversized": "\U0001f642" * 50_000}
    _rehash(behavior)
    assert not _measured(current)
    result = _compare(current, task_side("2025-11-25", tasks=True))
    assert result["capabilities"] == {"status": "unknown", "added": [], "removed": []}


def _declare_tasks(payload):
    universal = payload["universal"]
    previous = universal["capabilitySnapshot"]
    universal["capabilitySnapshot"] = snapshot(previous["observed"], sorted({*previous["declared"], TASK_LABEL}))


@pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18", "2026-07-28", None, "2025-11-25"])
@pytest.mark.parametrize("reverse", [False, True])
def test_declared_and_observed_task_delta_preserves_known_declaration(version, reverse):
    absent = task_side(version)
    observed = task_side("2025-11-25", tasks=True)
    _declare_tasks(observed)
    current, baseline = (observed, absent) if reverse else (absent, observed)
    result = _compare(current, baseline)
    # A known declaration delta counts once; an unmeasured observation is
    # still partial, not corroborating evidence of the same change.
    assert result["status"] == "changed"
    assert result["capabilities"] == {
        "status": "compared" if version == "2025-11-25" else "unknown",
        "added": [TASK_LABEL] if reverse else [],
        "removed": [] if reverse else [TASK_LABEL],
    }
    assert result.get("reason") == (None if version == "2025-11-25" else "task_coverage_unavailable")
    assert result["mcpToolInventory"] == "unchanged"
    assert valid_reply(result)


@pytest.mark.parametrize("retained", ["declared", "observed"])
@pytest.mark.parametrize("reverse", [False, True])
def test_retained_task_union_label_does_not_invent_a_delta(retained, reverse):
    before = task_side("2025-11-25", tasks=True)
    _declare_tasks(before)
    after = task_side("2025-03-26" if retained == "declared" else "2025-11-25", tasks=retained == "observed")
    if retained == "declared":
        _declare_tasks(after)
    current, baseline = (after, before) if reverse else (before, after)
    result = _compare(current, baseline)
    assert result["status"] == "unchanged"
    assert result["capabilities"] == {"status": "compared", "added": [], "removed": []}
    assert "reason" not in result


def test_partial_task_declaration_preserves_other_release_deltas():
    before = task_side("2025-11-25", tasks=True)
    _declare_tasks(before)
    after = task_side(
        "2025-03-26", extra=("resources",), score=81, findings=({"ruleId": "SYNTHETIC_RULE", "severity": "low"},)
    )
    result = _compare(after, before)
    assert result["status"] == "changed"
    assert result["capabilities"] == {"status": "unknown", "added": ["capability:resources"], "removed": [TASK_LABEL]}
    assert result["reason"] == "task_coverage_unavailable"
    assert result["scoreChange"] == 1
    assert result["findings"]["new"][0]["ruleId"] == "SYNTHETIC_RULE"
    assert result["mcpToolInventory"] == "unchanged"
    assert valid_reply(result)
