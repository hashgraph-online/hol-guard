"""The passive ABOM publishes one complete native-projected export."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.cli import abom_export
from codex_plugin_scanner.guard.models import GuardArtifact
from codex_plugin_scanner.guard.store import GuardStore

pytestmark = pytest.mark.usefixtures("native_hook_force")
_FEATURE = "abom-export-fragment-v1"
_NOW = "2026-10-01T12:00:00+00:00"


def _run(home: Path, *options: str) -> int:
    return main(["guard", "abom", "--guard-home", str(home), *options])


def _seed(home: Path) -> None:
    store = GuardStore(home)
    for harness, name in (("codex", "same-name"), ("opencode", "same-name | 🧭")):
        store.record_inventory_artifact(
            artifact=GuardArtifact(
                artifact_id=f"synthetic:{harness}",
                name=name,
                harness=harness,
                artifact_type="plugin",
                source_scope="global",
                config_path=str(home / f"{harness}-sample.json"),
            ),
            artifact_hash="a" * 64,
            policy_action="allow",
            changed=False,
            now=_NOW,
            approved=True,
        )


def test_public_packaged_route_preserves_existing_forms(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "guard"
    _seed(home)
    status = abom_export.native_runtime_status()
    assert status.capabilities is not None
    older = replace(
        status,
        capabilities=replace(
            status.capabilities, features=tuple(x for x in status.capabilities.features if x != _FEATURE)
        ),
    )
    for options in ((), ("--format", "markdown"), ("--format", "json"), ("--format", "markdown", "--json")):
        monkeypatch.setattr(abom_export, "native_runtime_status", lambda: older)
        assert _run(home, *options) == 0
        past = capsys.readouterr().out
        monkeypatch.setattr(abom_export, "native_runtime_status", lambda: status)
        if _FEATURE in status.capabilities.features:
            with monkeypatch.context() as current:
                current.setattr(abom_export, "_legacy_payload", lambda *_a, **_k: pytest.fail("modern fallback"))
                assert _run(home, *options) == 0
        else:
            assert _run(home, *options) == 0
        following = capsys.readouterr().out
        if past.startswith("{"):
            expected, actual = json.loads(past), json.loads(following)
            assert list(expected) == list(actual)
            for result in (expected, actual):
                assert result.pop("generated_at")
            assert expected == actual
            assert following.endswith("\n") and not following.endswith("\n\n")
        else:
            assert following == past
            assert following.endswith("\n\n")
            assert "same-name | 🧭" in following


@pytest.mark.parametrize("late", ["store", "binding", "timeout", "schema"])
def test_public_export_withholds_all_output_and_has_no_capable_fallback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, late: str
) -> None:
    home = tmp_path / "guard"
    _seed(home)
    store_calls: list[dict[str, object]] = []
    frames: list[dict[str, object]] = []
    status = abom_export.native_runtime_status()
    identity, capability = status.identity, status.capabilities
    assert identity is not None and capability is not None
    capable = replace(status, capabilities=replace(capability, features=tuple({*capability.features, _FEATURE})))
    monkeypatch.setattr(abom_export, "native_runtime_status", lambda: capable)

    original = GuardStore._native_store_call
    inventory = GuardStore(home).list_inventory()

    def inventory_reply(
        store: GuardStore, method: str, args: dict[str, object], *, busy_timeout_seconds: float | None = None
    ) -> object:
        if method != "list_artifact_inventory":
            return original(store, method, args, busy_timeout_seconds=busy_timeout_seconds)
        store_calls.append(args)
        if len(store_calls) == 1:
            return {"rows": inventory[:1], "next": {"artifact_id": "first-row"}}
        if late == "store":
            raise ValueError("synthetic_inventory_unavailable")
        return {"rows": inventory[1:], "next": None}

    def reply(path: Path, argv: tuple[str, ...], *, input_text: str, **kwargs: object) -> str | None:
        assert path == identity.path and argv == ("abom-export-fragment", "--stdin")
        frame = json.loads(input_text)
        frames.append(frame)
        assert len(frame["rows"]) == 1
        assert str(home) not in input_text
        if len(frames) == 2 and late == "timeout":
            return None
        return json.dumps(
            {
                "schema": "wrong-schema" if len(frames) == 2 and late == "schema" else _FEATURE,
                "request_sha256": "wrong-digest"
                if len(frames) == 2 and late == "binding"
                else hashlib.sha256(input_text.encode()).hexdigest(),
                "row_count": 1,
                "verdicts": ["allow"],
                "markdown": "# HOL Guard ABOM\n\n| synthetic |\n" if frame["header"] else "| synthetic |\n",
            }
        )

    monkeypatch.setattr(GuardStore, "_native_store_call", inventory_reply)
    monkeypatch.setattr(abom_export, "_BATCH_BYTES", 1)
    monkeypatch.setattr(abom_export, "_run_native_process", reply)
    monkeypatch.setattr(abom_export, "_legacy_payload", lambda *_a, **_k: pytest.fail("modern fallback"))
    if late == "store":
        with pytest.raises(SystemExit) as exit_info:
            _run(home, "--json")
        assert exit_info.value.code == 2
    else:
        assert _run(home, "--json") == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert ("synthetic_inventory_unavailable" if late == "store" else "native_abom_export_unavailable") in captured.err
    assert len(store_calls) == 2
    assert len(frames) == (0 if late == "store" else 2)
