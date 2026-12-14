"""Tests for recorded harness integration summaries, independent of install writes."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard.cli import managed_install_payload as module
from codex_plugin_scanner.guard.native_runner_authority import NativeRunnerAuthorityRefusalError


def test_the_bridge_does_not_send_the_manifest_or_overwrite_unrelated_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    def project(kind: str, args: dict[str, object]) -> dict[str, object]:
        assert kind == "harness_contract_registry"
        assert args == {
            "op": "managed_install_summary",
            "harness": "paseo",
            "manifest_mode": "native-provider-hooks",
        }
        return {
            "summary": {
                "primary_integration": "native-provider-hooks",
                "coverage_status": "limited",
                "active": False,
            }
        }

    monkeypatch.setattr(module, "native_runner_authority", project)
    manifest = {"mode": "native-provider-hooks", "config_path": "example/config.json", "shim_path": None}
    raw = {"harness": "paseo", "active": True, "manifest": manifest}
    assert module.managed_install_payload(raw) == {
        **raw,
        "primary_integration": "native-provider-hooks",
        "coverage_status": "limited",
        "config_path": "example/config.json",
        "mode": "native-provider-hooks",
    }
    assert set(raw) == {"harness", "active", "manifest"}


def test_an_older_registry_keeps_the_existing_report(monkeypatch: pytest.MonkeyPatch) -> None:
    def old_registry(*_args: object) -> dict[str, object]:
        raise NativeRunnerAuthorityRefusalError("native_runner_authority_invalid")

    monkeypatch.setattr(module, "native_runner_authority", old_registry)
    monkeypatch.setattr(module, "contract_for", lambda _harness: None)
    raw = {"harness": "example", "manifest": {"mode": "native-provider-hooks", "surfaces": []}}
    assert module.managed_install_payload(raw) == {
        **raw,
        "primary_integration": "native-provider-hooks",
        "coverage_status": "limited",
        "mode": "native-provider-hooks",
        "surfaces": [],
    }


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_the_real_registry_drives_the_managed_install_summary(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected_legacy(*_args: object) -> None:
        pytest.fail("The matching runtime must answer the summary directly.")

    monkeypatch.setattr(module, "_legacy_summary", unexpected_legacy)
    raw = {"harness": "paseo", "manifest": {"mode": "native-provider-hooks"}}
    assert module.managed_install_payload(raw) == {
        **raw,
        "native_hooks": False,
        "browser_fallback": False,
        "primary_integration": "native-provider-hooks",
        "coverage_status": "limited",
        "mode": "native-provider-hooks",
    }
