"""A shim bypass requires an explicit, request-bound native no-intent answer."""

from __future__ import annotations

import ast
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_package_authority as authority
from codex_plugin_scanner.guard.native_runtime_resilience import native_runtime_health_snapshot
from codex_plugin_scanner.guard.package_shim_gate import (
    package_shim_command_requires_external_archive_binding,
    package_shim_command_requires_guard,
)

_FIXTURE = Path(__file__).parent / "fixtures" / "direct-tool-python-shims.v1.json"


@pytest.fixture(autouse=True)
def resident_status(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        authority,
        "native_runtime_status",
        lambda **_kwargs: SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=Path("/inert/runtime"), sha256="a" * 64),
            capabilities=SimpleNamespace(features=("resident-protocol-v2", "package-authority-v1")),
        ),
    )


def _transport_reply(reply):
    def send(**kwargs: object) -> bytes | None:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        envelope = json.loads(payload)
        result = reply(request=envelope["request"]) if callable(reply) else reply
        return json.dumps(result).encode() if result is not None else None

    return send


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
    monkeypatch.setattr(authority, "native_resident_client_request", _transport_reply(reply))
    for route in (package_shim_command_requires_guard, package_shim_command_requires_external_archive_binding):
        with pytest.raises(authority.NativePackageIntentUnavailableError):
            route("npm", ("install", "inert-fixture"), workspace=tmp_path, guard_home=tmp_path)


def test_explicit_bound_no_intent_retains_verified_read_route(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(authority, "native_resident_client_request", _transport_reply(_bound_no_intent))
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

    monkeypatch.setattr(authority, "native_resident_client_request", _transport_reply(unbound))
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
    monkeypatch.setattr(
        authority, "native_resident_client_request", _transport_reply(_bound_no_intent if bound else None)
    )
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


@pytest.mark.parametrize("failure", ["binding", "payload", "private", "non_object", "status"])
def test_rejected_required_replies_do_not_reset_resident_failure_streak(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failure: str
) -> None:
    def rejected(**kwargs: object) -> object:
        reply = _bound_no_intent(**kwargs)
        if failure == "binding":
            reply["request_id"] = "different"
        elif failure == "payload":
            del reply["payload"]
        elif failure == "private":
            reply["payload"] = {"package_manager": "npm", "intent_kind": "install"}
        elif failure == "non_object":
            return []
        else:
            del reply["status"]
        return reply

    monkeypatch.setattr(authority, "native_resident_client_request", _transport_reply(rejected))
    for expected in range(1, 4):
        with pytest.raises(authority.NativePackageIntentUnavailableError):
            authority.package_intent_parse_native("npm --version", guard_home=tmp_path, require_answer=True)
        health = native_runtime_health_snapshot("a" * 64, tmp_path)
        assert health.consecutive_failures == expected
        assert health.resident_failures == expected
        assert health.state != "healthy"

    assert health.circuit_open
    monkeypatch.setattr(authority, "native_resident_client_request", _transport_reply(_bound_no_intent))
    assert authority.package_intent_parse_native("npm --version", guard_home=tmp_path, require_answer=True) is None
    health = native_runtime_health_snapshot("a" * 64, tmp_path)
    assert health.state == "healthy"
    assert health.consecutive_failures == 0
    assert not health.circuit_open


def test_optional_parse_keeps_legacy_unbound_null_health_accounting(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        authority,
        "native_resident_client_request",
        _transport_reply({"schema": "guard-package-authority-result.v1", "status": "ok", "payload": None}),
    )
    assert authority.package_intent_parse_native("npm --version", guard_home=tmp_path) is None
    health = native_runtime_health_snapshot("a" * 64, tmp_path)
    assert health.state == "healthy"
    assert health.consecutive_failures == 0


def test_a_starting_resident_keeps_the_command_in_its_usual_form(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The fallback names the program by path, so an approval of it never fits the next run."""

    from codex_plugin_scanner.guard import native_context

    home = tmp_path / "guard-home"
    prepared: list[Path] = []
    waits: list[float] = []

    def prepare(guard_home: Path) -> bool:
        prepared.append(guard_home)
        return True

    def starting(**kwargs: object) -> bytes | None:
        assert prepared == [home]
        wait = kwargs["timeout_seconds"]
        assert isinstance(wait, float)
        waits.append(wait)
        # A busy machine needs about twelve seconds for the first start.
        return _transport_reply(_bound_no_intent)(**kwargs) if wait > 12.0 else None

    monkeypatch.setattr(native_context, "ensure_resident_prerequisite", prepare)
    monkeypatch.setattr(authority, "native_resident_client_request", starting)
    arguments = ("--yes", "sample-tool@1.0.0")
    assert not package_shim_command_requires_external_archive_binding("npx", arguments, guard_home=home)
    assert len(waits) == 1
