"""Native static-verification selection, binding, and privacy regression cases."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from codex_plugin_scanner import verification_static_manifest as static
from codex_plugin_scanner import verification_static_manifest_legacy as legacy


def test_verified_prior_and_hostless_use_legacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(static, "_native_available", lambda: False)
    monkeypatch.setattr(
        static,
        "runtime_answer",
        lambda *_a, **_k: pytest.fail("prior must not dispatch"),
    )
    assert static.project_static_verification(tmp_path, include_manifest=True) == [
        *legacy._check_manifest(tmp_path),
        *legacy._check_marketplace(tmp_path),
    ]


@pytest.mark.parametrize("available", [True, None])
@pytest.mark.parametrize("include_manifest", [True, False])
def test_failed_probe_or_selected_runtime_does_not_fall_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, available: bool | None, include_manifest: bool
) -> None:
    monkeypatch.setattr(static, "_native_available", lambda: available)

    def fail_after_selection(_feature, _command, build, **_kwargs):
        assert available is True
        assert build() is not None
        return None

    monkeypatch.setattr(static, "runtime_answer", fail_after_selection)
    monkeypatch.setattr(legacy, "_check_manifest", lambda *_a: pytest.fail("legacy must not execute"))
    monkeypatch.setattr(legacy, "_check_marketplace", lambda *_a: pytest.fail("legacy must not execute"))
    cases = static.project_static_verification(tmp_path, include_manifest=include_manifest)
    expected_components = ["manifest", "marketplace"] if include_manifest else ["marketplace"]
    assert [row.component for row in cases] == expected_components
    assert all(not row.passed and row.classification == "unavailable" for row in cases)


@pytest.mark.parametrize("corruption", [None, "sha", "disposition", "message", "extra"])
def test_bound_native_projection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, corruption: str | None) -> None:
    root = tmp_path / ".codex-plugin"
    root.mkdir()
    (root / "plugin.json").write_text(
        json.dumps(
            {
                "name": "private-plugin",
                "version": "1",
                "description": "private-description",
                "interface": {"composerIcon": "./private-asset.png"},
            }
        ),
        encoding="utf-8",
    )
    actual = [*legacy._check_manifest(tmp_path), *legacy._check_marketplace(tmp_path)]
    monkeypatch.setattr(static, "_native_available", lambda: True)

    def reply(_feature, _command, build, **_kwargs):
        wire = build()
        assert "private-" not in wire
        rows = [
            {
                "component": c.component,
                "name": c.name,
                "passed": c.passed,
                "classification": c.classification,
                "message": c.message.replace("./private-asset.png", "{assets}"),
            }
            for c in actual
        ]
        answer = {
            "schema": static._SCHEMA,
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "cases": rows,
        }
        if corruption == "sha":
            answer["request_sha256"] = "0" * 64
        elif corruption == "disposition":
            rows[0]["passed"] = False
        elif corruption == "message":
            next(row for row in rows if row["name"] == "interface assets")["message"] = "forged {assets}"
        elif corruption == "extra":
            rows[0]["extra"] = "unexpected"
        return answer

    monkeypatch.setattr(static, "runtime_answer", reply)
    candidate = static.project_static_verification(tmp_path, include_manifest=True)
    if corruption is None:
        assert candidate == actual
    else:
        assert [row.component for row in candidate] == ["manifest", "marketplace"]
        assert all(not row.passed and row.classification == "unavailable" for row in candidate)


def test_known_capacity_uses_historical_report_before_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "marketplace.json").write_text(
        json.dumps({"name": "synthetic", "plugins": [{"source": "./one"}, {"source": "./two"}]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(static, "_native_available", lambda: True)
    monkeypatch.setattr(static, "_MAX_ROWS", 1)
    monkeypatch.setattr(
        static,
        "runtime_answer",
        lambda *_a, **_k: pytest.fail("oversized request must not dispatch"),
    )
    actual = static.project_static_verification(tmp_path, include_manifest=False)
    assert actual == legacy._check_marketplace(tmp_path)


def test_invalid_runtime_is_not_legacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_runtime

    candidate = tmp_path / "_native" / "fixture"
    candidate.parent.mkdir()
    candidate.write_bytes(b"invalid runtime")
    monkeypatch.setattr(native_runtime, "native_mode", lambda: "auto")
    monkeypatch.setattr(native_runtime, "_bundled_runtime_candidate", lambda: candidate)
    monkeypatch.setattr(native_runtime, "_runtime_candidates", lambda: (candidate,))
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        lambda **_k: SimpleNamespace(available=False, compatible=False, mode="auto", identity=None, capabilities=None),
    )
    assert static._native_available() is None
    candidate.unlink()
    assert static._native_available() is False
