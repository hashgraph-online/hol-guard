"""Public conformance output exposes only the runtime's strict pass bit."""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.cli import integrations_command as command


@pytest.mark.parametrize(
    ("name", "operation", "label"),
    [
        ("conformance", "provider-conformance", "Secret-provider conformance"),
        ("secret-conformance", "secret-provider-conformance", "Secret-provider manifest"),
    ],
)
@pytest.mark.parametrize("as_json", [True, False])
@pytest.mark.parametrize("fields", [{"passed": True}, {"passed": False}, {}, {"passed": 1}, {"passed": "true"}])
def test_conformance_preserves_exact_public_output(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    operation: str,
    label: str,
    as_json: bool,
    fields: dict[str, object],
) -> None:
    sent: list[tuple[str, object]] = []

    def native(line: str, *, command: str = "provider-conformance") -> dict[str, object]:
        sent.append((command, json.loads(line)))
        return {
            "ok": True,
            **fields,
            "provider_id": "provider.sample",
            "checks": [{"id": "compile", "problems": ["fixture detail"]}],
            "recordings": 2,
            "corpus_rows": 4,
            "local_enablement_required": True,
            "problems": ["fixture internal field"],
        }

    monkeypatch.setattr(command, "_native_request", native)
    output, errors = io.StringIO(), io.StringIO()
    args = argparse.Namespace(integrations_command=name, manifest="sample-manifest.json", json=as_json)
    passed = fields.get("passed") is True
    status = command.run_integrations_command(args, output_stream=output, error_stream=errors)
    assert status == (0 if passed else 1)
    expected = json.dumps({"passed": passed}) if as_json else f"{label} {'passes' if passed else 'fails'}."
    assert output.getvalue() == expected + "\n"
    assert errors.getvalue() == ""
    assert sent == [(operation, {"manifest": str(Path(args.manifest).absolute())})]


@pytest.mark.parametrize("as_json", [True, False])
def test_secret_conformance_keeps_native_refusal_off_the_pass_path(
    monkeypatch: pytest.MonkeyPatch, as_json: bool
) -> None:
    monkeypatch.setattr(command, "_native_request", lambda *_args, **_kwargs: {"ok": False, "error": "sample_invalid"})
    output, errors = io.StringIO(), io.StringIO()
    args = argparse.Namespace(integrations_command="secret-conformance", manifest="sample-manifest.json", json=as_json)
    assert command.run_integrations_command(args, output_stream=output, error_stream=errors) == 2
    expected = "The secret-provider manifest could not be checked."
    if as_json:
        assert (
            output.getvalue()
            == json.dumps({"ok": False, "error": {"code": "sample_invalid", "message": expected}}) + "\n"
        )
        assert errors.getvalue() == ""
    else:
        assert output.getvalue() == ""
        assert errors.getvalue() == f"sample_invalid: {expected}\n"
