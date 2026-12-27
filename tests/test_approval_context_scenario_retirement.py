"""The retired scenario clients retain wire shape and refusal boundaries."""

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_context
from codex_plugin_scanner.guard.runtime import approval_context
from tests import approval_context_scenarios as scenarios


def test_context_scenarios_not_shipped() -> None:
    for name in (
        "build_approval_context_token",
        "resolved_runtime_launch_executable",
        "runtime_launch_identity_matches",
        "build_configured_environment_hash",
        "_require_json_component",
        "_configured_values_payload",
    ):
        assert not hasattr(approval_context, name)
    for name in ("context_runtime_executable_identity", "context_runtime_launch_identity_matches"):
        assert not hasattr(native_context, name)
        assert name not in native_context.__all__
    for name in (
        "build_consumer_approval_context_token",
        "approval_context_token_is_well_formed",
        "build_runtime_launch_identity",
        "runtime_launch_identity_is_reusable",
        "resolved_runtime_launch_argv",
    ):
        assert callable(getattr(approval_context, name))


def test_configured_environment_wire_preserves_collision_order(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def capture(kind, fields):
        calls.append((kind, fields))
        return {"digest": "synthetic-digest"}

    monkeypatch.setattr(approval_context, "_context_digest_result", capture)
    assert (
        scenarios.build_configured_environment_hash({" KEY": "a", "KEY": "b"}, configured_keys=(" KEY ", "KEY"))
        == "synthetic-digest"
    )
    assert calls == [
        (
            "configured_environment_hash",
            {
                "values": [[" KEY", "a"], ["KEY", "b"]],
                "configured_keys": [" KEY ", "KEY"],
            },
        )
    ]
    with pytest.raises(TypeError):
        scenarios.build_configured_environment_hash("not-a-mapping")
    assert len(calls) == 1


def test_executable_identity_queries_preserve_bound_cwd_and_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = []

    def capture(kind, fields, *, guard_home):
        calls.append((kind, fields, guard_home))
        return {"status": "ok", "runtime_identity": {"status": "verified"}, "runtime_identity_match": True}

    monkeypatch.setattr(native_context, "_resolve_digest_home", lambda supplied: supplied or tmp_path)
    monkeypatch.setattr(native_context, "native_context_digest", capture)
    assert scenarios.context_runtime_executable_identity(
        "./tool", cwd=tmp_path, search_path="", require_executable=False
    ) == {"status": "verified"}
    assert scenarios.runtime_launch_identity_matches(
        {"example": "identity"}, "./tool", cwd=tmp_path, launch_env={"PATH": ""}, args=("arg",), direct_executable=True
    )
    assert calls == [
        (
            "runtime_executable_identity",
            {
                "command": "./tool",
                "search_path": "",
                "cwd": str(tmp_path),
                "home_dir": None,
                "require_executable": False,
            },
            tmp_path,
        ),
        (
            "runtime_launch_identity_matches",
            {
                "expected_identity": {"example": "identity"},
                "command": "./tool",
                "args": ["arg"],
                "structured_command": False,
                "direct_executable": True,
                "search_path": None,
                "cwd": str(tmp_path),
                "launch_env": {"PATH": ""},
            },
            tmp_path,
        ),
    ]


def test_scenario_failures_do_not_return_verified_identity(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(native_context, "_resolve_digest_home", lambda supplied: supplied or tmp_path)
    monkeypatch.setattr(native_context, "native_context_digest", lambda *_args, **_kwargs: None)
    with pytest.raises(ValueError, match="native_runtime_executable_identity_unavailable"):
        scenarios.context_runtime_executable_identity("tool")
    with pytest.raises(ValueError, match="native_runtime_launch_identity_matches_unavailable"):
        scenarios.runtime_launch_identity_matches({}, "tool")

    def refuse(*_args, **_kwargs):
        raise approval_context.NativeContextDigestUnavailableError("unavailable")

    monkeypatch.setattr(approval_context, "_context_digest_result", refuse)
    monkeypatch.setattr(approval_context, "current_extension_control_binding_digest", lambda: "synthetic")
    token = scenarios.build_approval_context_token(
        identity="tool", content="test", capabilities=[], policy="review", sandbox={}
    )
    assert token.startswith(native_context._UNBOUND_PREFIX)
    assert not approval_context.approval_context_token_is_well_formed(token)
    assert scenarios.build_configured_environment_hash({}) == native_context._UNBOUND_PREFIX + "configured-environment"
