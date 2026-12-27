"""A sensitive read the hook parser matches is never reported as no_match.

``cat ~/.aws/credentials`` has no versioned extension rule, so extension
matching finds nothing. The hook's sensitive-request parser still matches it,
and inspection used to print NO_MATCH beside a trace that said
"sensitive-action-classification matched", while its own native floor was
already review. A parser label never raises an allow floor by itself.
"""

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.cli.render_command_inspection import plain_text_command_inspection
from codex_plugin_scanner.guard.runtime import command_inspection
from codex_plugin_scanner.guard.runtime.secret_file_request_services.request_models import ToolActionRequestMatch

_COMMAND = "cat ~/.aws/credentials"
_REASON = "Synthetic: the command reads a cloud credential file."


class _Model:
    normalized_text = _COMMAND
    wrapper_chain = ()
    confidence = "exact"

    def to_dict(self) -> dict[str, object]:
        return {"normalized_text": self.normalized_text}


def _evaluation(floor: str) -> SimpleNamespace:
    return SimpleNamespace(
        command=_Model(),
        matched=False,
        matches=(),
        minimum_action=floor,
        controlling_rule_id=None,
        controlling_action_class=None,
        controlling_reason=None,
        risk_classes=(),
    )


def _inspect(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    sensitive: bool,
    floor: str = "review",
    signals: object = None,
) -> dict[str, object]:
    reviewed = SimpleNamespace(
        evaluation=_evaluation(floor),
        snapshot=None,
        payload={"decision": "allow", "minimum_action": "allow", "explicitly_benign": False},
    )
    match = ToolActionRequestMatch(
        tool_name="Shell",
        normalized_tool_name="shell",
        command_text=_COMMAND,
        action_class="synthetic_credential_read",
        reason=_REASON,
    )
    monkeypatch.setattr(command_inspection, "review_command_native", lambda *_a, **_k: reviewed)
    monkeypatch.setattr(
        command_inspection, "extract_sensitive_tool_action_request", lambda *_a, **_k: match if sensitive else None
    )
    monkeypatch.setattr(command_inspection, "evaluate_command", lambda *_a, **_k: _evaluation(floor))
    monkeypatch.setattr(command_inspection, "build_tool_action_request_artifact", lambda *_a, **_k: object())
    monkeypatch.setattr(command_inspection, "artifact_risk_signals_v2", signals or (lambda _artifact: ()))
    return command_inspection.inspect_command(_COMMAND, cwd=tmp_path, home_dir=tmp_path, guard_home=tmp_path)


def test_sensitive_read_without_an_extension_rule_is_reviewed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    result = _inspect(monkeypatch, tmp_path, sensitive=True)

    assert result["status"] == "review"
    assert result["minimum_action"] == "review"
    assert result["classification"]["matched"] is True
    assert result["classification"]["action_class"] == "synthetic_credential_read"
    assert result["classification"]["reason"] == _REASON
    steps = {step["step"]: step["result"] for step in result["trace"]}
    assert steps["sensitive-action-classification"] == "matched"

    text = plain_text_command_inspection(result)
    assert "HOL Guard command inspection: REVIEW" in text
    assert "Action class: synthetic_credential_read" in text
    assert "No sensitive action matched" not in text


def test_a_command_nothing_matches_stays_no_match(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    result = _inspect(monkeypatch, tmp_path, sensitive=False)

    assert result["status"] == "no_match"
    assert result["classification"]["matched"] is False


def test_a_parser_label_does_not_raise_an_allow_floor(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    result = _inspect(monkeypatch, tmp_path, sensitive=True, floor="allow")

    assert result["status"] == "no_match"
    assert result["minimum_action"] == "allow"
    assert result["classification"]["action_class"] is None


def test_unavailable_risk_signals_keep_the_review(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def _unavailable(_artifact: object) -> tuple[()]:
        raise command_inspection.NativeArtifactRiskError("native_artifact_risk_unavailable")

    result = _inspect(monkeypatch, tmp_path, sensitive=True, signals=_unavailable)

    assert result["status"] == "review"
    assert result["minimum_action"] == "review"
    assert result["signals"] == []
    steps = {step["step"]: step["result"] for step in result["trace"]}
    assert steps["risk-signal-derivation"] == "unavailable"
    assert [step["step"] for step in result["trace"]].count("risk-signal-derivation") == 1
