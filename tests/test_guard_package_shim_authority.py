"""A shim bypass requires an explicit, request-bound native no-intent answer."""

from __future__ import annotations

import ast
import json
import os
import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_package_authority as authority
from codex_plugin_scanner.guard.package_shim_gate import (
    package_shim_command_requires_external_archive_binding,
    package_shim_command_requires_guard,
)

_FIXTURE = Path(__file__).parent / "fixtures" / "direct-tool-python-shims.v1.json"


def _bound_no_intent(**kwargs: object) -> dict[str, object]:
    request = kwargs["request"]
    assert isinstance(request, dict)
    return {
        "schema": "guard-package-authority-result.v1",
        "status": "ok",
        "payload": None,
        "request_id": request["request_id"],
        "request_sha256": "sha256:"
        + authority._canonical_request_sha256({key: value for key, value in request.items() if value is not None}),
    }


@pytest.mark.parametrize(
    "reply",
    [
        None,
        {},
        {"payload": []},
        {"payload": None},
        {"payload": None, "request_id": "different", "request_sha256": "sha256:unbound"},
    ],
)
def test_unknown_package_authority_never_returns_a_shim_bypass(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, reply: object
) -> None:
    monkeypatch.setattr(authority, "_resident_request", lambda **_kwargs: reply)
    for route in (package_shim_command_requires_guard, package_shim_command_requires_external_archive_binding):
        with pytest.raises(authority.NativePackageIntentUnavailableError):
            route("npm", ("install", "inert-fixture"), workspace=tmp_path, guard_home=tmp_path)


def test_explicit_bound_no_intent_retains_verified_read_route(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(authority, "_resident_request", _bound_no_intent)
    assert package_shim_command_requires_guard("npm", ("--version",), workspace=tmp_path, guard_home=tmp_path) is False
    assert (
        package_shim_command_requires_external_archive_binding(
            "npm", ("--version",), workspace=tmp_path, guard_home=tmp_path
        )
        is False
    )


@pytest.mark.parametrize("field", ["request_id", "request_sha256"])
def test_wrong_binding_is_not_an_authoritative_null(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, field: str
) -> None:
    def unbound(**kwargs: object) -> dict[str, object]:
        reply = _bound_no_intent(**kwargs)
        reply[field] = "different"
        return reply

    monkeypatch.setattr(authority, "_resident_request", unbound)
    with pytest.raises(authority.NativePackageIntentUnavailableError, match="native_package_intent_unbound"):
        package_shim_command_requires_guard("npm", ("--version",), workspace=tmp_path, guard_home=tmp_path)


@pytest.mark.parametrize("bound", [False, True])
def test_generated_shim_route_uses_protected_fallback_not_real_manager_on_unknown_authority(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bound: bool
) -> None:
    # Execute exactly the generated legacy shim's routing function, exception
    # handling and first branch. The real-manager entrypoint is an inert
    # marker; no package command, process, or network action is performed.
    source = json.loads(_FIXTURE.read_text())["cases"][0]["source"]
    nodes = ast.parse(source).body
    index = next(
        at
        for at, node in enumerate(nodes)
        if isinstance(node, ast.FunctionDef) and node.name == "_command_guard_requirements"
    )
    assert isinstance(nodes[index + 1], ast.Try)
    assert isinstance(nodes[index + 2], ast.If)
    route = ast.Module(body=nodes[index : index + 3], type_ignores=[])
    calls: list[str] = []
    monkeypatch.setattr(sys, "argv", ["shim", "--version"] if bound else ["shim", "install", "inert-fixture"])
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(authority, "_resident_request", _bound_no_intent if bound else lambda **_kwargs: None)
    context = {
        "os": os,
        "sys": sys,
        "Path": Path,
        "command_name": "npm",
        "guard_workspace": str(tmp_path),
        "guard_cli_cwd": str(Path(__file__).parents[1] / "src"),
        "guard_home": str(tmp_path),
        "shim_probe": False,
        "_exec_real_manager": lambda: calls.append("manager"),
    }
    exec(compile(route, "<generated-shim-route>", "exec"), context)
    assert context["guard_required"] is not bound
    assert context["external_archive_binding_required"] is not bound
    assert calls == (["manager"] if bound else [])
