"""Native scanner score projection through the public JSON CLI."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner import action_runner, score_registry
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.mdm import runtime_request

_FEATURE = "native-scanner-score-dimensions-v1"


def _prior_request(request: runtime_request.RequestWithFeatures) -> dict[str, object]:
    # The existing tests exercise the exact older selected runtime wire.
    assert isinstance(request, runtime_request.RequestWithFeatures)
    facts = request.build((_FEATURE,))
    assert isinstance(facts, dict)
    return dict(facts)


def _cli_args(root: Path) -> list[str]:
    manifest = root / ".codex-plugin"
    manifest.mkdir(parents=True, exist_ok=True)
    _ = (manifest / "plugin.json").write_text('{"name":"example","version":"1.0.0"}', encoding="utf-8")
    return [
        "scan",
        str(root),
        "--format",
        "json",
        "--source-revision",
        "a" * 40,
        "--package-digest",
        "sha256:" + "b" * 64,
    ]


def _decision(output: str) -> str:
    return json.dumps(json.loads(output)["universal"]["decision"], ensure_ascii=False)


@pytest.mark.parametrize("fault", ["no-reply", "malformed", "deep-response"])
def test_selected_score_failure_does_not_publish(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fault: str,
) -> None:
    report = tmp_path / "report.json"
    _ = report.write_text("previous report", encoding="utf-8")
    original: Callable[..., dict[str, object] | None] = runtime_request.runtime_answer
    received: list[dict[str, object]] = []

    def run(
        feature: str,
        command: str,
        request: runtime_request.RequestWithFeatures,
        **kwargs: object,
    ) -> dict[str, object] | None:
        if feature != _FEATURE:
            return original(feature, command, request, **kwargs)
        received.append(_prior_request(request))
        if fault == "deep-response":
            raise RecursionError
        return {"weightedScore": False} if fault == "malformed" else None

    def no_compat(**_kwargs: object) -> None:
        pytest.fail("selected runtime must not fall back")

    monkeypatch.setattr(runtime_request, "runtime_answer", run)
    monkeypatch.setattr(score_registry, "_legacy_score_dimensions", no_compat)
    assert main([*_cli_args(tmp_path), "--output", str(report)]) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "native_scanner_score_dimensions_unavailable" in captured.err
    assert report.read_text(encoding="utf-8") == "previous report"
    [facts] = received
    assert set(facts) == {
        "schema",
        "score_version",
        "effective_score",
        "coverage",
        "revision",
        "digest",
        "lockfile",
        "runtime_verified",
        "critical",
        "high",
        "policy_pass",
    }
    assert facts["revision"] is True and facts["digest"] is True


def test_native_score_cli_order_and_equivalence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    original: Callable[..., dict[str, object] | None] = runtime_request.runtime_answer
    if not runtime_request.runtime_offers(_FEATURE):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching scanner score runtime required")
        pytest.skip("matching scanner score runtime unavailable")

    def no_score_feature(feature: str, *args: object, **kwargs: object) -> dict[str, object] | None:
        return None if feature == _FEATURE else original(feature, *args, **kwargs)

    args = _cli_args(tmp_path)
    with monkeypatch.context() as old:
        old.setattr(runtime_request, "runtime_answer", no_score_feature)
        assert main(args) == 0
        compat = _decision(capsys.readouterr().out)

    def no_compat(**_kwargs: object) -> None:
        pytest.fail("matching runtime must produce dimensions")

    monkeypatch.setattr(score_registry, "_legacy_score_dimensions", no_compat)
    assert main(args) == 0
    assert _decision(capsys.readouterr().out) == compat


def _valid_score_reply(facts: dict[str, object]) -> dict[str, object]:
    provenance = "+".join(
        label
        for key, label in (
            ("revision", "source-revision-asserted"),
            ("digest", "package-digest-asserted"),
            ("lockfile", "lockfiles"),
        )
        if facts[key]
    )
    labels = (
        "static-findings",
        "coverage",
        provenance or "no-provenance-evidence",
        "behavior-receipt" if facts["runtime_verified"] else "no-behavior-receipt",
        "no-maintenance-evidence",
        "redacted-evidence",
    )
    scores = (
        cast(int, facts["effective_score"]),
        cast(int, facts["coverage"]),
        len(provenance.split("+")) * 25 if provenance else 0,
        100 if facts["runtime_verified"] else 0,
        0,
        100 if facts["revision"] or facts["digest"] else 50,
    )
    weights = score_registry.SCORE_DIMENSION_WEIGHTS
    total = round(sum(score * weight for score, weight in zip(scores, weights.values(), strict=True)) / 100)
    if facts["critical"] or not facts["policy_pass"]:
        total = 0
        reasons = ["score_capped_blocked"]
    elif facts["high"]:
        total = min(total, 69)
        reasons = ["score_capped_high_risk"]
    else:
        reasons = []
    return {
        "schema": "guard.scanner-score-dimensions.v1",
        "scoreVersion": "security-score.v4",
        "weightedScore": total,
        "reasonCodes": reasons,
        "scoreDimensions": {
            key: {"score": score, "weight": weights[key], "evidence": label}
            for key, score, label in zip(score_registry.SCORE_DIMENSION_KEYS, scores, labels, strict=True)
        },
    }


@pytest.mark.parametrize("field", [*score_registry.SCORE_DIMENSION_KEYS, "weightedScore"])
def test_contradictory_native_score_is_not_published(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], field: str
) -> None:
    original: Callable[..., dict[str, object] | None] = runtime_request.runtime_answer

    def run(
        feature: str, command: str, request: runtime_request.RequestWithFeatures, **kwargs: object
    ) -> dict[str, object] | None:
        if feature != _FEATURE:
            return original(feature, command, request, **kwargs)
        reply = _valid_score_reply(_prior_request(request))
        if field == "weightedScore":
            reply[field] = 99
        else:
            rows = cast(dict[str, dict[str, object]], reply["scoreDimensions"])
            rows[field]["score"] = 0 if rows[field]["score"] else 100
            reply["weightedScore"] = round(
                sum(cast(int, row["score"]) * cast(int, row["weight"]) for row in rows.values()) / 100
            )
        return reply

    monkeypatch.setattr(runtime_request, "runtime_answer", run)
    assert main(_cli_args(tmp_path)) == 2
    capture = capsys.readouterr()
    assert not capture.out
    assert "native_scanner_score_dimensions_unavailable" in capture.err


@pytest.mark.parametrize("dimension", score_registry.SCORE_DIMENSION_KEYS)
def test_noncanonical_evidence_label_rejects_whole_score(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], dimension: str
) -> None:
    original: Callable[..., dict[str, object] | None] = runtime_request.runtime_answer

    def run(
        feature: str, command: str, request: runtime_request.RequestWithFeatures, **kwargs: object
    ) -> dict[str, object] | None:
        if feature != _FEATURE:
            return original(feature, command, request, **kwargs)
        reply = _valid_score_reply(_prior_request(request))
        rows = cast(dict[str, dict[str, object]], reply["scoreDimensions"])
        rows[dimension]["evidence"] = "not-a-score-evidence-label"
        return reply

    monkeypatch.setattr(runtime_request, "runtime_answer", run)
    assert main(_cli_args(tmp_path)) == 2
    capture = capsys.readouterr()
    assert not capture.out
    assert "native_scanner_score_dimensions_unavailable" in capture.err


@pytest.mark.parametrize(
    ("mode", "output_format", "refuse_at"),
    [("scan", "json", 1), ("scan", "json", 2), ("scan", "markdown", 2), ("scan", "markdown", 3), ("submit", "json", 2)],
)
def test_action_selected_score_refusal_preserves_report_and_sidecar(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mode: str,
    output_format: str,
    refuse_at: int,
) -> None:
    package = tmp_path / "example"
    _ = _cli_args(package)
    report = tmp_path / "report.json"
    sidecar = tmp_path / "sidecar.json"
    outputs = tmp_path / "outputs.txt"
    _ = report.write_bytes(b"previous report")
    _ = sidecar.write_bytes(b"previous sidecar")
    for key, value in {
        "PLUGIN_DIR": str(package),
        "MODE": mode,
        "FORMAT": output_format,
        "OUTPUT": str(report),
        "UNIVERSAL_OUTPUT": str(sidecar),
        "ONLINE": "false",
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
        "REPORT_TO_HOL": "false",
        "UPLOAD_SARIF": "false",
        "SUBMISSION_ENABLED": "false",
        "PR_COMMENT": "off",
        "PUBLISH_HINT": "false",
        "WRITE_STEP_SUMMARY": "false",
        "GITHUB_OUTPUT": str(outputs),
        "GITHUB_EVENT_PATH": "",
    }.items():
        monkeypatch.setenv(key, value)
    original: Callable[..., dict[str, object] | None] = runtime_request.runtime_answer
    score_requests: list[dict[str, object]] = []
    if refuse_at == 3:
        # Force local PR comment rendering; a failed score must not publish it.
        event_path = tmp_path / "event.json"
        _ = event_path.write_text('{"pull_request":{"number":1}}', encoding="utf-8")
        for key, value in {
            "PR_COMMENT": "always",
            "GITHUB_EVENT_PATH": str(event_path),
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REPOSITORY": "example-org/example",
            "GITHUB_TOKEN": "test-only-no-network",
        }.items():
            monkeypatch.setenv(key, value)

        def no_publication(**_kwargs: object) -> None:
            pytest.fail("selected score failure must not publish a PR comment")

        monkeypatch.setattr(action_runner, "upsert_pr_comment", no_publication)

    def run(
        feature: str, command: str, request: runtime_request.RequestWithFeatures, **kwargs: object
    ) -> dict[str, object] | None:
        if feature != _FEATURE:
            return original(feature, command, request, **kwargs)
        facts = _prior_request(request)
        score_requests.append(facts)
        return None if len(score_requests) == refuse_at else _valid_score_reply(facts)

    monkeypatch.setattr(runtime_request, "runtime_answer", run)
    assert action_runner.main() == 2
    assert len(score_requests) == refuse_at
    capture = capsys.readouterr()
    assert "native_scanner_score_dimensions_unavailable" in capture.err
    assert "Report written" not in capture.out and "Submission artifact written" not in capture.out
    assert report.read_bytes() == b"previous report"
    assert sidecar.read_bytes() == b"previous sidecar"
    lines = outputs.read_text(encoding="utf-8").splitlines()
    assert "action_exit_code=2" in lines
    assert "report_path=" in lines and "universal_path=" in lines
