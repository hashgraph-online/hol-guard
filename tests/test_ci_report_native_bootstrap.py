"""The opt-in Action runtime setup uses only a previously verified manifest."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from codex_plugin_scanner.guard.cli import native_wheel_sources, update_native_wheel

from codex_plugin_scanner.ci_report_native_bootstrap import install_report_runtime


@pytest.fixture
def public_event(tmp_path: Path) -> dict[str, str]:
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"repository": {"private": False, "full_name": "example/catalog"}}), encoding="utf-8")
    return {
        "GITHUB_REPOSITORY": "example/catalog",
        "GITHUB_EVENT_PATH": str(event),
        "GITHUB_SHA": "a" * 40,
        "GITHUB_RUN_ID": "123",
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://example.invalid/token",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fixture",
    }


@pytest.mark.parametrize("change", ["private", "missing_permission", "non_github"])
def test_provisioning_is_skipped_without_confirmed_public_reporting(
    change: str, public_event: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected() -> bool:
        pytest.fail("ineligible jobs must not inspect or provision a native runtime")

    monkeypatch.setattr(update_native_wheel, "bundled_native_runtime_missing", unexpected)
    if change == "private":
        Path(public_event["GITHUB_EVENT_PATH"]).write_text(
            json.dumps({"repository": {"private": True, "full_name": "example/catalog"}}), encoding="utf-8"
        )
    elif change == "missing_permission":
        public_event.pop("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    else:
        public_event["GITHUB_SERVER_URL"] = "https://example.invalid"
    assert install_report_runtime(public_event)


@pytest.mark.parametrize("outcome", ["verified", "unverified", "missing_manifest"])
def test_provisioning_installs_only_a_manifest_bound_payload(
    outcome: str, public_event: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    wheel = Path("fixture.whl")
    appended = "a" * 64
    manifest = None if outcome == "missing_manifest" else {"fixture.whl": appended}
    monkeypatch.setattr(update_native_wheel, "bundled_native_runtime_missing", lambda: True)
    monkeypatch.setattr(native_wheel_sources, "installed_native_wheel_manifest", lambda _version: manifest)

    def download(_version: str) -> SimpleNamespace:
        calls.append("download")
        return SimpleNamespace(
            path=wheel,
            sha256=appended if outcome == "verified" else "b" * 64,
            cleanup=lambda: calls.append("cleanup"),
        )

    monkeypatch.setattr(update_native_wheel, "download_native_wheel", download)
    monkeypatch.setattr(update_native_wheel, "install_native_payload", lambda _path: calls.append("install"))
    assert install_report_runtime(public_event) is (outcome == "verified")
    assert calls == {
        "verified": ["download", "install", "cleanup"],
        "unverified": ["download", "cleanup"],
        "missing_manifest": [],
    }[outcome]
